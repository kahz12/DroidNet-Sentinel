"""
Service banner parsing and CPE 2.3 mapping for CVE Watcher and Hunter.

Maps normalized nmap product banners to NVD CPE 2.3 vendor:product identifiers
(with optional part prefix ``o:`` or ``h:`` for OS/firmware entries such as
MikroTik RouterOS; defaults to application ``a:``).
"""

import re

from droidnet.core.risk import is_port_line

# Static map for common server, router, IoT and pentest services seen in nmap
# banners. Key = normalized product string (lowercase). Value = "vendor:product"
# (part defaults to "a"), "o:vendor:product" / "h:vendor:product", or a tuple
# of them when NVD files a product's CVEs under more than one vendor name.
_PRODUCT_TO_CPE: dict[str, str | tuple[str, ...]] = {
    "apache httpd":                  "apache:http_server",
    "apache":                        "apache:http_server",
    "apache tomcat":                 "apache:tomcat",
    "tomcat":                        "apache:tomcat",
    "nginx":                         "nginx:nginx",
    "openssh":                       "openbsd:openssh",
    "dropbear":                      "dropbear_ssh_project:dropbear_ssh",
    "microsoft iis":                 "microsoft:internet_information_services",
    "iis":                           "microsoft:internet_information_services",
    # NVD files MySQL under Oracle (oracle:mysql:8.0.36 has 73 CVEs,
    # mysql:mysql:8.0.36 has 2 and no dictionary entry).
    "mysql":                         "oracle:mysql",
    "mariadb":                       "mariadb:mariadb",
    "postgresql":                    "postgresql:postgresql",
    "vsftpd":                        "vsftpd_project:vsftpd",
    "proftpd":                       "proftpd:proftpd",
    "pure-ftpd":                     "pureftpd:pure-ftpd",
    "exim":                          "exim:exim",
    "postfix":                       "postfix:postfix",
    "dovecot":                       "dovecot:dovecot",
    "samba smbd":                    "samba:samba",
    "samba":                         "samba:samba",
    "isc bind":                      "isc:bind",
    "bind":                          "isc:bind",
    "dnsmasq":                       "thekelleys:dnsmasq",
    "lighttpd":                      "lighttpd:lighttpd",
    "redis":                         "redis:redis",
    "memcached":                     "memcached:memcached",
    "mongodb":                       "mongodb:mongodb",
    "elasticsearch":                 "elastic:elasticsearch",
    # libupnp, common in routers' UPnP services. NVD splits its CVEs across
    # the old and the current project name with no overlap.
    "portable sdk for upnp devices": ("libupnp_project:libupnp", "pupnp_project:pupnp"),
    "portable sdk for upnp":         ("libupnp_project:libupnp", "pupnp_project:pupnp"),
    # Routers, embedded firmware, IoT and common pentest services.
    "busybox":                       "busybox:busybox",
    "mini_httpd":                    "acme:mini_httpd",
    "micro_httpd":                   "acme:micro_httpd",
    "thttpd":                        "acme:thttpd",
    "goahead":                       "embedthis:goahead",
    "goahead-webs":                  "embedthis:goahead",
    "boa":                           "boa:boa",
    "rompager":                      "allegrosoft:rompager",
    "allegro rompager":              "allegrosoft:rompager",
    "mosquitto":                     "eclipse:mosquitto",
    "eclipse mosquitto":             "eclipse:mosquitto",
    "net-snmp":                      "net-snmp:net-snmp",
    "mikrotik routeros":             "o:mikrotik:routeros",
    "routeros":                      "o:mikrotik:routeros",
    "eclipse jetty":                 "eclipse:jetty",
    "jetty":                         "eclipse:jetty",
    "jenkins":                       "jenkins:jenkins",
    "docker":                        "docker:docker",
    "docker engine":                 "docker:docker",
    "squid":                         "squid-cache:squid",
    "squid http proxy":              "squid-cache:squid",
    "haproxy":                       "haproxy:haproxy",
    "openvpn":                       "openvpn:openvpn",
}

# Generic role words nmap appends to product names ("PostgreSQL DB",
# "Microsoft IIS httpd", "Redis key-value store", "BusyBox telnetd").
# One trailing suffix is stripped to retry the exact lookup. Never prefix-match
# instead: "Apache ActiveMQ", "Elasticsearch Kibana" or "Dovecot Pigeonhole sieve"
# are different products and must never borrow another product's CPE.
_NMAP_ROLE_SUFFIXES = (
    "key-value store", "rest api",
    "httpd", "smtpd", "imapd", "pop3d", "ftpd", "sshd", "smbd",
    "telnetd", "snmpd", "db",
)

# Products whose NVD CPE names keep the release suffix in the *update* field
# (dictionary: openssh 9.6:p1, proftpd 1.3.5:a).
_UPDATE_SUFFIX_PRODUCTS = {"openbsd:openssh", "proftpd:proftpd"}
_VERSION_UPDATE_RE = re.compile(r"(\d+(?:\.\d+)+)([a-z]+\d*)", re.IGNORECASE)

# Products whose CVE descriptions use another name than nmap's banner.
_DESCRIPTION_NAMES = {
    "apache:http_server":                "Apache HTTP Server",
    "apache:tomcat":                     "Apache Tomcat",
    "dropbear_ssh_project:dropbear_ssh": "Dropbear",
    "eclipse:mosquitto":                 "Eclipse Mosquitto",
}

# nmap prints a version it could only narrow down as a wildcard range
# ("Samba smbd 3.X - 4.X"). Strip it so it does not become part of the product.
_WILDCARD_VERSION = re.compile(r"\s*\b\d+\.[xX](?:\s*-\s*\d+\.[xX])?\s*$")

# MariaDB 10+ answers MySQL clients as "5.5.5-<real version>".
_MARIADB_COMPAT = re.compile(r"\b5\.5\.5-(\d+\.\d+[\w.]*)")

# Curated NSE script summaries appended by sentinel._parse_ports.
_NSE_SUFFIX = re.compile(r"\s*\[nse:.*\]\s*$")
_INNER_PARENS = re.compile(r"\([^()]*\)")
_SERVICE_VERSION_RE = re.compile(r"(?:\d+\.\d|\s\d)")

# Linux distribution indicators in Nmap service banners (outside NSE output).
# Distro-packaged services frequently backport security patches while keeping
# the upstream version number, so CVE matches carry an explicit advisory note.
_DISTRO_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("Ubuntu",      re.compile(r"\bubuntu\b|ubuntu\d+", re.IGNORECASE)),
    ("Debian",      re.compile(r"\bdebian\b|\+deb\d+u\d+", re.IGNORECASE)),
    ("RHEL",        re.compile(r"\b(?:red\s*hat|rhel)\b|\.el\d+", re.IGNORECASE)),
    ("CentOS",      re.compile(r"\bcentos\b", re.IGNORECASE)),
    ("Fedora",      re.compile(r"\bfedora\b|\.fc\d+", re.IGNORECASE)),
    ("AlmaLinux",   re.compile(r"\balmalinux\b", re.IGNORECASE)),
    ("Rocky Linux", re.compile(r"\brocky\s*linux\b", re.IGNORECASE)),
    ("SUSE",        re.compile(r"\b(?:open)?suse\b", re.IGNORECASE)),
    ("Alpine",      re.compile(r"\balpine\b", re.IGNORECASE)),
)


def detect_distro_backport(port_entry: str) -> str | None:
    """Return the Linux distro name when *port_entry*'s banner shows a distro package."""
    if not is_port_line(port_entry):
        return None
    parts = port_entry.split(None, 3)
    if len(parts) < 4:
        return None
    banner = _NSE_SUFFIX.sub("", parts[3])
    for distro, pattern in _DISTRO_PATTERNS:
        if pattern.search(banner):
            return distro
    return None


def _lookup_vendor_products(product: str) -> tuple[str, ...]:
    """Map an nmap product string to its '[part:]vendor:product' names; () if unknown."""
    key = " ".join(product.lower().split())
    found = _PRODUCT_TO_CPE.get(key)
    if found is None:
        for suffix in _NMAP_ROLE_SUFFIXES:
            if key.endswith(" " + suffix):
                found = _PRODUCT_TO_CPE.get(key[: -len(suffix) - 1])
                break
    if found is None:
        return ()
    return (found,) if isinstance(found, str) else found


def build_cpe_names(product: str, version: str) -> list[str]:
    """
    Build every cpeName 2.3 for (product, version) from the static map.
    Returns [] if the product is unknown or the version is missing.

    NVD requires the exact version for cpeName; without it, the endpoint
    rejects the query, so we only emit CPEs when we have both.
    """
    if not version:
        return []

    names = []
    for entry in _lookup_vendor_products(product):
        parts = entry.split(":")
        if len(parts) == 3 and parts[0] in ("a", "o", "h"):
            part, vendor_product = parts[0], f"{parts[1]}:{parts[2]}"
        else:
            part, vendor_product = "a", entry
        cpe_version, update = version, "*"
        if vendor_product in _UPDATE_SUFFIX_PRODUCTS:
            split = _VERSION_UPDATE_RE.fullmatch(version)
            if split:
                cpe_version, update = split.group(1), split.group(2).lower()
        names.append(f"cpe:2.3:{part}:{vendor_product}:{cpe_version}:{update}:*:*:*:*:*:*")
    return names


def _description_name(product: str) -> str:
    """How CVE descriptions name *product*: nmap's string minus a role word."""
    for entry in _lookup_vendor_products(product):
        key = entry.split(":", 1)[1] if entry.count(":") == 2 else entry
        if key in _DESCRIPTION_NAMES:
            return _DESCRIPTION_NAMES[key]
    name = " ".join(product.split())
    for suffix in _NMAP_ROLE_SUFFIXES:
        if name.lower().endswith(" " + suffix):
            return name[: -len(suffix) - 1]
    return name


def parse_service_info(port_entry: str) -> dict | None:
    """
    Extract structured service info from an nmap port line.

    Input:  "80/tcp   open  http    Apache httpd 2.4.29 ((Ubuntu)) [nse: http-title: Home]"
    Output: {"port": "80/tcp", "proto": "http", "product": "Apache httpd",
             "version": "2.4.29", "raw": "Apache httpd 2.4.29"}

    version is "" when nmap did not determine one. Returns None for markers
    ("Shield intact", "Error: ...") and port lines without a banner.
    """
    if not is_port_line(port_entry):
        return None

    parts = port_entry.split()
    if len(parts) < 4:
        return None

    port_id = parts[0]       # 80/tcp
    proto = parts[2]         # http
    remainder = " ".join(parts[3:])

    # Strip NSE summaries appended by deep/standard scans before parsing product/version.
    remainder = _NSE_SUFFIX.sub("", remainder).strip()
    # nmap's extra info sits in (possibly nested) parentheses: "((Ubuntu))", "(workgroup: X)".
    while True:
        stripped = _INNER_PARENS.sub("", remainder)
        if stripped == remainder:
            break
        remainder = stripped
    remainder = remainder.strip()
    remainder = _WILDCARD_VERSION.sub("", remainder)

    # The product is what precedes the first dotted number.
    version_match = re.search(r"(\d+\.\d[\w.]*)", remainder)
    if version_match:
        version = version_match.group(1)
        product = remainder[:version_match.start()].strip()
    else:
        version = ""
        product = remainder

    mariadb = _MARIADB_COMPAT.search(remainder) if "mariadb" in remainder.lower() else None
    if mariadb:
        product, version = "MariaDB", mariadb.group(1)

    if not product or len(product) < 2:
        return None

    return {
        "port": port_id,
        "proto": proto,
        "product": product,
        "version": version,
        "raw": f"{product} {version}".strip(),
    }


def build_search_keywords(targets: dict) -> list[dict]:
    """
    From scan targets, build a list of unique service queries.

    Returns list of dicts with keys: keyword (product and version as one
    string), product, version ("" when unknown), port, ips (list), and
    distro (Linux distro name when every detected instance carries a
    distro-package banner, else None).
    """
    seen: dict[str, dict] = {}
    distros_by_key: dict[str, set[str]] = {}
    has_upstream: set[str] = set()

    for ip, port_entries in targets.items():
        for entry in port_entries:
            info = parse_service_info(entry)
            if not info:
                continue

            key = info["raw"].lower()
            if key not in seen:
                seen[key] = {
                    "keyword": info["raw"],
                    "product": info["product"],
                    "version": info["version"],
                    "port": info["port"],
                    "ips": [],
                    "distro": None,
                }
                distros_by_key[key] = set()
            if ip not in seen[key]["ips"]:
                seen[key]["ips"].append(ip)
            distro = detect_distro_backport(entry)
            if distro:
                distros_by_key[key].add(distro)
            else:
                has_upstream.add(key)

    for key, item in seen.items():
        if distros_by_key[key] and key not in has_upstream:
            item["distro"] = "/".join(sorted(distros_by_key[key]))

    return list(seen.values())


def _host_service_signatures(ports: list[str]) -> tuple[set[str], set[str]]:
    """Return ``(exact_services, unversioned_names)`` exposed by open ports.

    ``exact_services`` holds normalized product+version banners (e.g.
    ``"lighttpd 1.4.55"``). ``unversioned_names`` holds bare product names and
    Nmap service tokens (e.g. ``"lighttpd"``, ``"http"``) so alerts persisted
    without a version number still match.
    """
    exact: set[str] = set()
    unversioned: set[str] = set()
    for entry in ports:
        if not is_port_line(entry):
            continue
        parts = entry.split()
        if len(parts) >= 3:
            unversioned.add(parts[2].lower())
        info = parse_service_info(entry)
        if info:
            exact.add(info["raw"].lower())
            unversioned.add(info["product"].lower())
    return exact, unversioned


def service_matches_ports(service: str, ports: list[str]) -> bool:
    """True when an alert's *service* is still exposed by *ports* in a scan.

    Prevents patched services, closed ports or DHCP-reassigned IPs from
    carrying stale CVE/exploit risk into newer scans and audit reports.
    """
    svc = " ".join((service or "").split()).lower()
    if not svc or not ports:
        return False
    exact, unversioned = _host_service_signatures(ports)
    if not exact and not unversioned:
        return False
    if svc in exact:
        return True
    # Only fall back to bare product/protocol when the alert has no version;
    # a versioned alert like "lighttpd 1.4.55" must not match "lighttpd 1.4.76".
    if not _SERVICE_VERSION_RE.search(svc):
        return svc in unversioned
    return False
