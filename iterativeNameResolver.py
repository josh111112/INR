from dnslib import DNSRecord, RCODE, QTYPE
from socket import socket, SOCK_DGRAM, AF_INET
import random
import time



ROOT_SERVER = "199.7.83.42"    # ICANN Root Server 
DNS_PORT = 53
TIMEOUT = 2.0
MAX_STEPS = 40

CACHE = {}


def _qtype_num(rt):
    if isinstance(rt, int):
        return rt
    try:
        return QTYPE.get(rt)
    except Exception:
        # Fallback to common types
        return {"A":1, "NS":2, "CNAME":5}.get(str(rt).upper(), 1)

def get_dns_record(udp_socket, domain: str, parent_server: str, record_type):
    """
    Send a single DNS query to parent_server for domain/record_type.
    Return a dict with rcode, answers, authority, additional.
    Each section is a list of (name, type, data, ttl) with type as string like 'A' or 'NS'.
    """

    key = (domain.rstrip('.').lower(), str(record_type).upper(), str(parent_server))


    if key in CACHE:
        print("CACHE HIT", key)
        return CACHE[key]
    

    q = DNSRecord.question(domain, qtype=_qtype_num(record_type))
    q.header.rd = 0  # recursion desired = 0 (iterative)
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(4096)
    resp = DNSRecord.parse(pkt)

    def _pack(rrs):
        out = []
        for rr in rrs:
            try:
                tname = QTYPE[rr.rtype]
            except Exception:
                tname = str(rr.rtype)
            out.append((str(rr.rname), tname, str(rr.rdata), rr.ttl))
        return out

    parsed = {
        "rcode": resp.header.rcode,      # 0 = NOERROR, 3 = NXDOMAIN
        "answers": _pack(resp.rr),
        "authority": _pack(resp.auth),
        "additional": _pack(resp.ar),
    }

    CACHE[key] = parsed
    return parsed

def _glue_ip(additional, ns_names):
    ns_set = {n.rstrip('.') for n in ns_names}
    for name, t, data, _ in additional:
        if t == "A" and name.rstrip('.') in ns_set:
            return data  # IPv4
    return None

def _ns_names(authority):
    return [data for name, t, data, _ in authority if t == "NS"]

def _answers_for(name, answers):
    name = name.rstrip('.')
    matched = []
    for rrname, t, data, ttl in answers:
        if rrname.rstrip('.') == name:
            matched.append((t, data, ttl))
    return matched

def resolve_host_a(sock, hostname, start_server=ROOT_SERVER):
    """
    Returns IPv4 string or None.
    """
    cur_name = hostname.rstrip('.')
    parent = start_server
    for _ in range(MAX_STEPS):
        resp = get_dns_record(sock, cur_name, parent, "A")
        # A answer?
        for t, data, _ in _answers_for(cur_name, resp["answers"]):
            if t == "A":
                return data
            if t == "CNAME":
                cur_name = data.rstrip('.')
                break  # restart loop with CNAME target
        else:
            # no direct answer, follow NS referral
            ns_list = _ns_names(resp["authority"])
            if not ns_list:
                return None
            glue = _glue_ip(resp["additional"], ns_list)
            if glue:
                parent = glue
                continue
            # no glue: resolve first NS name to an A, then continue
            ns_host = ns_list[0].rstrip('.')
            ns_ip = resolve_host_a(sock, ns_host, ROOT_SERVER)
            if ns_ip:
                parent = ns_ip
                continue
            return None
    return None

def resolve_iterative_a(sock, qname, start_server=ROOT_SERVER):
    """
    Iteratively resolve qname to an IPv4.
    Follows CNAMEs and NS referrals. Uses glue when present.
    """
    name = qname.rstrip('.')
    parent = start_server
    for _ in range(MAX_STEPS):
        # Ask current parent for the A record
        resp = get_dns_record(sock, name, parent, "A")

        # Check for A answer or CNAME
        matched = _answers_for(name, resp["answers"])
        for t, data, _ in matched:
            if t == "A":
                return {"status": "OK", "name": name, "ip": data}
            if t == "CNAME":
                name = data.rstrip('.')
                break  # continue outer loop with new name
        else:
            # No answer; follow delegation
            ns_list = _ns_names(resp["authority"])
            if not ns_list:
                # NXDOMAIN or NODATA
                if resp["rcode"] == 3:
                    return {"status": "NXDOMAIN", "name": name}
                return {"status": "NODATA", "name": name}

            glue = _glue_ip(resp["additional"], ns_list)
            if glue:
                parent = glue
                continue

            # No glue: resolve NS host to an A, then continue
            ns_host = ns_list[0].rstrip('.')
            ns_ip = resolve_host_a(sock, ns_host, ROOT_SERVER)
            if ns_ip:
                parent = ns_ip
                continue

            return {"status": "FAIL", "reason": "no glue and NS host unresolved", "ns": ns_host}

    return {"status": "FAIL", "reason": "max steps exceeded", "name": name}
       

if __name__ == "__main__":
    with socket(AF_INET, SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        try:
            while True:
                try:
                    searchName = input("Enter a domain name or commands (.list .clear .remove N .exit) > ").strip()
                except EOFError:
                    break

                if not searchName:
                    continue

                if searchName == '.exit':
                    break
                if searchName == '.list':
                    for k in CACHE:
                        print(k, '->', CACHE[k]['answers'])
                    continue
                if searchName == '.clear':
                    CACHE.clear()
                    print("Cache cleared")
                    continue
                if searchName.startswith('.remove'):
                    parts = searchName.split()
                    if len(parts) == 2 and parts[1].isdigit():
                        idx = int(parts[1])
                        if 0 <= idx < len(CACHE):
                            key = list(CACHE.keys())[idx]
                            del CACHE[key]
                            print(f"Removed cache entry {key}")
                        else:
                            print("Invalid index")
                    continue

                out = resolve_iterative_a(sock, searchName, ROOT_SERVER)
                print(out)

        finally:
            sock.close()