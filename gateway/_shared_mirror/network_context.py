"""Passive RIPEstat context for already-authorized HTTPS response addresses."""
from datetime import datetime, timezone
import ipaddress
import json
from threading import BoundedSemaphore

import httpx

SOURCE = "https://stat.ripe.net/data/network-info/data.json"
SOURCE_LABEL = "RIPEstat RIS"
PROVIDER_SLOTS = BoundedSemaphore(4)
MAX_ROUTES = 4
ROUTE_SCHEMA = {"type":"object","required":["prefix","asns"],"additionalProperties":False,
                "properties":{"prefix":{"type":"string","maxLength":49},
                              "asns":{"type":"array","minItems":1,"maxItems":16,
                                      "items":{"type":"integer","minimum":1,"maximum":4294967295}}}}
BASELINE_SCHEMA = {"type":"object","required":["domain","status","routes","source","observed_utc"],
                   "properties":{"domain":{"type":"string","maxLength":253},
                                 "source":{"const":SOURCE_LABEL},
                                 "observed_utc":{"type":"string","maxLength":40},
                                 "status":{"enum":["complete","partial","unknown","not_observed"]},
                                 "routes":{"type":"array","maxItems":MAX_ROUTES,"items":ROUTE_SCHEMA}}}


def _network(prefix):
    if not isinstance(prefix,str) or not 1<=len(prefix)<=49 or "%" in prefix:
        raise ValueError
    route=ipaddress.ip_network(prefix)
    if not route.is_global:
        raise ValueError
    return route


def _asns(values, *, accept_strings=False):
    if not isinstance(values,list) or not 1<=len(values)<=16:
        raise ValueError
    normalized=[]
    for value in values:
        if accept_strings and isinstance(value,str) and value.isascii() and value.isdecimal() and len(value)<=10:
            value=int(value)
        if type(value) is not int or not 1<=value<=4294967295:
            raise ValueError
        normalized.append(value)
    return tuple(sorted(set(normalized)))


def _identity(prefix,asns):
    return str(_network(prefix)),_asns(asns)


def parse_response(payload,address):
    data=payload["data"]
    if payload.get("status")!="ok" or payload.get("status_code")!=200:
        raise ValueError
    prefix=_network(data["prefix"])
    if address not in prefix:
        raise ValueError
    return str(prefix),_asns(data["asns"],accept_strings=True)


def lookup(address):
    try:
        ip=ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in address:
            return None
    except ValueError:
        return None
    if not PROVIDER_SLOTS.acquire(timeout=.3):
        return None
    try:
        with httpx.Client(timeout=2,follow_redirects=False) as client:
            with client.stream("GET",SOURCE,params={"resource":str(ip)}) as response:
                response.raise_for_status()
                raw=bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    if len(raw)+len(chunk)>16384:
                        return None
                    raw.extend(chunk)
        return parse_response(json.loads(raw),ip)
    except (httpx.HTTPError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        return None
    finally:
        PROVIDER_SLOTS.release()


def observation(domain,routes,status,*,reasons=()):
    return {"domain":domain,"status":status,"source":SOURCE_LABEL,"source_url":SOURCE,
            "observed_utc":datetime.now(timezone.utc).isoformat(timespec="microseconds"),"reasons":list(reasons),
            "routes":[{"prefix":prefix,"asns":list(asns)} for prefix,asns in sorted(set(routes))]}


def _timestamp(value):
    if not isinstance(value,str) or not 1<=len(value)<=40:
        raise ValueError
    parsed=datetime.fromisoformat(value[:-1]+"+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None:
        raise ValueError
    return parsed.astimezone(timezone.utc)


def previous(domain,body):
    try:
        if (not isinstance(body,dict) or body.get("domain")!=domain or body.get("source")!=SOURCE_LABEL
                or body.get("status") not in {"complete","partial","unknown","not_observed"}):
            raise ValueError
        routes=body["routes"]
        if not isinstance(routes,list) or len(routes)>MAX_ROUTES:
            raise ValueError
        identities=set()
        for route in routes:
            if not isinstance(route,dict) or set(route)!={"prefix","asns"}:
                raise ValueError
            identities.add(_identity(route["prefix"],route["asns"]))
        if body["status"]=="complete" and not identities:
            raise ValueError
        return body["status"],identities,_timestamp(body["observed_utc"])
    except (KeyError,ValueError,TypeError,OverflowError):
        raise ValueError("Supply the prior RIPEstat network receipt for the same hostname.") from None


def change(prior,current):
    if prior is None:
        return {"status":"not_compared"}
    context={"baseline_source":"caller_supplied","baseline_observed_utc":prior[2].isoformat()}
    if prior[2]>_timestamp(current["observed_utc"]):
        return {**context,"status":"unknown","reason":"baseline_newer_than_observation"}
    if prior[0]!="complete" or current.get("status")!="complete":
        return {**context,"status":"unknown","reason":"incomplete_network_evidence",
                "current_status":current["status"],"current_reasons":current["reasons"]}
    latest={_identity(row["prefix"],row["asns"]) for row in current["routes"]}
    old=prior[1]
    result={**context,"status":"changed" if latest!=old else "unchanged"}
    for field,difference in (("added",latest-old),("removed",old-latest)):
        result[field]=[{"prefix":prefix,"asns":list(asns)} for prefix,asns in sorted(difference)]
    return result
