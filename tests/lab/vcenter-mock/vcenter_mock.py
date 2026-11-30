#!/usr/bin/env python3
"""LAB-MOCK, KEIN vCenter.

Stellt eine vCenter-aehnliche vim25-SOAP-Fassade (apiType=VirtualCenter) bereit, damit der
vCenter-Pfad von zerolog-migrate (Cluster/HA/DRS-Discovery, Lease-Redirect auf ESXi-Hosts)
im Lab ohne vCenter-Lizenz geprueft werden kann.

- Datacenter, Cluster, HA/DRS-Konfiguration, Regeln und Gruppen kommen aus einer JSON-Datei
  (--topology). Sie sind synthetisch und werden NICHT auf die ESXi-Hosts angewendet.
- VM-Inventar, VM-Property-Reads, ExportVm, HttpNfcLease* und Power-Operationen werden an
  ECHTE ESXi-Hosts weitergeleitet (--esxi). MoRefs bekommen ein Praefix pro Host
  (`<name>--<moref>`), damit VMs mehrerer Hosts in einem Inventar erscheinen.
- Wie echtes vCenter liefert die Lease-`deviceUrl` die ECHTE ESXi-Host-Adresse; der Client
  laedt die Disks also direkt vom ESXi-Host (der `*`-Platzhalter des ESXi wird ersetzt).

Nur Python-3-Standardbibliothek. Nicht fuer Produktion, keine Haertung, keine Rechtepruefung
ausser dem Facade-Login.
"""

import argparse
import hashlib
import html
import http.client
import json
import re
import secrets
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from xml.sax.saxutils import escape

ROOT_FOLDER = "group-d1"
DC_MOREF = "datacenter-2"
PROXY_TYPES = ("VirtualMachine", "HttpNfcLease", "Task")
# Typen, deren MoRefs in ESXi-Antworten ein Host-Praefix bekommen.
PREFIX_TYPES = PROXY_TYPES + ("Datastore", "Network", "ResourcePool", "Folder")


def envelope(inner):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<soapenv:Body>{inner}</soapenv:Body></soapenv:Envelope>"
    )


def fault(kind, msg):
    return envelope(
        "<soapenv:Fault><faultcode>ServerFaultCode</faultcode>"
        f"<faultstring>{escape(msg)}</faultstring>"
        f'<detail><{kind}Fault xmlns="urn:vim25"/></detail></soapenv:Fault>'
    )


def tag_text(body, tag):
    m = re.search(rf"<{tag}(?:\s[^>]*)?>(.*?)</{tag}>", body, re.S)
    return html.unescape(m.group(1).strip()) if m else None


def method_name(body):
    m = re.search(r"<soapenv:Body>\s*<(?:\w+:)?(\w+)", body) or re.search(
        r"Body[^>]*>\s*<(?:\w+:)?(\w+)", body
    )
    return m.group(1) if m else ""


def moref_of(body, mo_type):
    m = re.search(rf'<\w+[^>]*(?<![:\w])type="{mo_type}"[^>]*>([^<]+)<', body)
    return m.group(1).strip() if m else None


class EsxiHost:
    """Sitzung zu einem echten ESXi-Host (Login lazy, Cookie, ServiceContent-MoRefs)."""

    def __init__(self, name, url, user, password, insecure, pin_sha256):
        self.name = name
        u = urlparse(url)
        self.host = u.hostname
        self.port = u.port or 443
        self.netloc = u.netloc
        self.user = user
        self.password = password
        self.insecure = insecure
        self.pin = pin_sha256.replace(":", "").lower() if pin_sha256 else None
        self.cookie = None
        self.sc = {}
        self.lock = threading.Lock()

    def _ctx(self):
        if self.insecure or self.pin:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        return ssl.create_default_context()

    def _post(self, inner, action='"urn:vim25/7.0"'):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self._ctx(), timeout=120)
        try:
            conn.connect()
            if self.pin:
                der = conn.sock.getpeercert(binary_form=True)
                if hashlib.sha256(der).hexdigest() != self.pin:
                    raise RuntimeError(f"TLS-Pin fuer ESXi '{self.name}' stimmt nicht")
            headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": action}
            if self.cookie:
                headers["Cookie"] = self.cookie
            conn.request("POST", "/sdk", body=envelope(inner).encode(), headers=headers)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            for k, v in resp.getheaders():
                if k.lower() == "set-cookie" and "vmware_soap_session" in v:
                    self.cookie = v.split(";")[0].strip()
            return resp.status, data
        finally:
            conn.close()

    def ensure_login(self):
        with self.lock:
            if self.cookie and self.sc:
                return
            _, xml = self._post(
                '<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">'
                "ServiceInstance</_this></RetrieveServiceContent>",
                '"urn:vim25/4.1"',
            )
            for key in ("rootFolder", "propertyCollector", "viewManager", "sessionManager"):
                self.sc[key] = tag_text(xml, key) or ""
            self.api = tag_text(xml, "apiVersion") or "7.0"
            status, xml = self._post(
                f'<Login xmlns="urn:vim25"><_this type="SessionManager">'
                f'{escape(self.sc["sessionManager"])}</_this><userName>{escape(self.user)}'
                f"</userName><password>{escape(self.password)}</password></Login>"
            )
            if status != 200 or "Fault" in xml:
                self.cookie = None
                raise RuntimeError(f"ESXi-Login an '{self.name}' fehlgeschlagen")

    def call(self, inner):
        self.ensure_login()
        status, xml = self._post(inner, f'"urn:vim25/{self.api}"')
        if "NotAuthenticated" in xml:
            self.cookie = None
            self.ensure_login()
            status, xml = self._post(inner, f'"urn:vim25/{self.api}"')
        return status, xml


class Facade:
    def __init__(self, args):
        self.topo = json.load(open(args.topology, encoding="utf-8"))
        self.user = args.user
        self.password = open(args.password_file, encoding="utf-8").read().strip()
        self.sessions = set()
        self.views = {}
        self.lock = threading.Lock()
        self.hosts = {}
        for spec in args.esxi:
            name, rest = spec.split("=", 1)
            parts = rest.split(",")
            url, user, passfile = parts[0], parts[1], parts[2]
            pin = next((p[7:] for p in parts[3:] if p.startswith("sha256=")), None)
            password = open(passfile, encoding="utf-8").read().strip()
            self.hosts[name] = EsxiHost(name, url, user, password, args.esxi_insecure, pin)
        self.vm_cache = (0.0, {})
        # Fallback, falls ESXi-NFC das Session-Cookie des ESXi verlangt (der Client kennt nur
        # das Facade-Cookie): Disk-URLs zeigen dann auf den Mock, der mit ESXi-Cookie streamt.
        self.nfc_proxy = args.nfc_proxy
        self.public_host = args.public_host or args.listen

    # ---------------- Moref-Umschreibung ----------------
    def host_moref(self, name):
        return f"host-{name}"

    def rewrite_response(self, host, xml):
        def repl(m):
            mo_type, val = m.group(2), m.group(3)
            if mo_type == "HostSystem":
                return f"{m.group(1)}{self.host_moref(host.name)}<"
            return f"{m.group(1)}{host.name}--{val}<"

        types = "|".join(PREFIX_TYPES + ("HostSystem",))
        xml = re.sub(rf'(<\w+[^>]*(?<![:\w])type="({types})"[^>]*>)([^<]+)<', repl, xml)
        # ESXi liefert `https://*/nfc/...`; echtes vCenter setzt die Host-Adresse ein.
        xml = xml.replace("://*/", f"://{host.netloc}/").replace("://*:", f"://{host.host}:")
        if self.nfc_proxy:
            for netloc in {host.netloc, f"{host.host}:{host.port}", host.host}:
                xml = xml.replace(
                    f"https://{netloc}/nfc/",
                    f"https://{self.public_host}/nfc-proxy/{host.name}/nfc/",
                )
        return xml

    def rewrite_request(self, host, body):
        types = "|".join(PROXY_TYPES)
        body = re.sub(
            rf'(<\w+[^>]*(?<![:\w])type="(?:{types})"[^>]*>){re.escape(host.name)}--([^<]+)<',
            r"\1\2<",
            body,
        )
        body = re.sub(
            r'(type="PropertyCollector"[^>]*>)[^<]+<',
            lambda m: f'{m.group(1)}{host.sc["propertyCollector"]}<',
            body,
        )
        return body

    def owner_of(self, body):
        for t in PROXY_TYPES:
            mo = moref_of(body, t)
            if mo and "--" in mo:
                name = mo.split("--", 1)[0]
                if name in self.hosts:
                    return self.hosts[name]
        return None

    def inner_of(self, body):
        m = re.search(r"<(?:\w+:)?Body[^>]*>(.*)</(?:\w+:)?Body>", body, re.S)
        return m.group(1) if m else body

    # ---------------- ESXi-Aggregation ----------------
    def esxi_vm_objects(self, host, propset_xml):
        host.ensure_login()
        _, xml = host.call(
            f'<CreateContainerView xmlns="urn:vim25"><_this type="ViewManager">'
            f'{host.sc["viewManager"]}</_this><container type="Folder">{host.sc["rootFolder"]}'
            "</container><type>VirtualMachine</type><recursive>true</recursive>"
            "</CreateContainerView>"
        )
        view = tag_text(xml, "returnval")
        objects = []
        try:
            body = (
                f'<RetrievePropertiesEx xmlns="urn:vim25"><_this type="PropertyCollector">'
                f'{host.sc["propertyCollector"]}</_this><specSet>{propset_xml}'
                f'<objectSet><obj type="ContainerView">{view}</obj><skip>true</skip>'
                '<selectSet xsi:type="TraversalSpec" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                "<name>traverseEntities</name><type>ContainerView</type><path>view</path>"
                "<skip>false</skip></selectSet></objectSet></specSet>"
                "<options><maxObjects>500</maxObjects></options></RetrievePropertiesEx>"
            )
            _, xml = host.call(body)
            while True:
                objects += re.findall(r"<objects>.*?</objects>", xml, re.S)
                token = tag_text(xml, "token")
                if not token:
                    break
                _, xml = host.call(
                    f'<ContinueRetrievePropertiesEx xmlns="urn:vim25"><_this type="PropertyCollector">'
                    f'{host.sc["propertyCollector"]}</_this><token>{escape(token)}</token>'
                    "</ContinueRetrievePropertiesEx>"
                )
        finally:
            host.call(
                f'<DestroyView xmlns="urn:vim25"><_this type="ContainerView">{view}</_this>'
                "</DestroyView>"
            )
        return [self.rewrite_response(host, o) for o in objects]

    def vm_name_map(self):
        ts, cached = self.vm_cache
        if time.time() - ts < 60 and cached:
            return cached
        names = {}
        for host in self.hosts.values():
            for obj in self.esxi_vm_objects(
                host, "<propSet><type>VirtualMachine</type><pathSet>name</pathSet></propSet>"
            ):
                mo = re.search(r"<obj[^>]*>([^<]+)</obj>", obj).group(1)
                nm = tag_text(obj, "val")
                if nm:
                    names[nm] = mo
        self.vm_cache = (time.time(), names)
        return names

    # ---------------- Synthetische Topologie ----------------
    def vm_ref(self, name):
        mo = self.vm_name_map().get(name)
        if not mo:
            print(f"WARN: VM '{name}' aus der Topologie nicht auf den ESXi-Hosts gefunden",
                  file=sys.stderr)
            mo = f"missing--{name}"
        return f'<vm type="VirtualMachine">{escape(mo)}</vm>'

    def cluster_moref(self, idx):
        return f"domain-c{idx + 7}"

    def cluster_config_ex(self, c):
        ha = c.get("ha", {})
        out = ['<val xsi:type="ClusterConfigInfoEx"><dasConfig>']
        out.append(f"<enabled>{str(ha.get('enabled', False)).lower()}</enabled>")
        out.append(f"<vmMonitoring>{ha.get('vm_monitoring', 'vmMonitoringDisabled')}</vmMonitoring>")
        out.append("<hostMonitoring>enabled</hostMonitoring><defaultVmSettings>")
        out.append(f"<restartPriority>{ha.get('restart_priority', 'medium')}</restartPriority>")
        out.append(f"<isolationResponse>{ha.get('isolation_response', 'none')}</isolationResponse>")
        out.append("</defaultVmSettings></dasConfig>")
        for o in c.get("vm_overrides", []):
            mo = self.vm_name_map().get(o["vm"], f"missing--{o['vm']}")
            out.append(
                f'<dasVmConfig><key type="VirtualMachine">{escape(mo)}</key><dasSettings>'
                f"<restartPriority>{o.get('restart_priority', 'clusterRestartPriority')}</restartPriority>"
                f"<isolationResponse>{o.get('isolation_response', 'clusterIsolationResponse')}</isolationResponse>"
                "</dasSettings></dasVmConfig>"
            )
        out.append(
            f"<drsConfig><enabled>{str(c.get('drs', {}).get('enabled', False)).lower()}</enabled>"
            "<defaultVmBehavior>fullyAutomated</defaultVmBehavior></drsConfig>"
        )
        for i, r in enumerate(c.get("rules", []), start=1):
            common = (
                f"<key>{i}</key><enabled>{str(r.get('enabled', True)).lower()}</enabled>"
                f"<name>{escape(r['name'])}</name>"
                f"<mandatory>{str(r.get('mandatory', False)).lower()}</mandatory>"
            )
            if r["type"] in ("anti_affinity", "affinity"):
                xsi = "ClusterAntiAffinityRuleSpec" if r["type"] == "anti_affinity" else "ClusterAffinityRuleSpec"
                vms = "".join(self.vm_ref(v) for v in r.get("vms", []))
                out.append(f'<rule xsi:type="{xsi}">{common}{vms}</rule>')
            elif r["type"] == "vm_host":
                extra = f"<vmGroupName>{escape(r['vm_group'])}</vmGroupName>"
                if r.get("affine_host_group"):
                    extra += f"<affineHostGroupName>{escape(r['affine_host_group'])}</affineHostGroupName>"
                if r.get("anti_affine_host_group"):
                    extra += f"<antiAffineHostGroupName>{escape(r['anti_affine_host_group'])}</antiAffineHostGroupName>"
                out.append(f'<rule xsi:type="ClusterVmHostRuleInfo">{common}{extra}</rule>')
        for gr in c.get("vm_groups", []):
            vms = "".join(self.vm_ref(v) for v in gr.get("vms", []))
            out.append(f'<group xsi:type="ClusterVmGroup"><name>{escape(gr["name"])}</name>{vms}</group>')
        for gr in c.get("host_groups", []):
            hs = "".join(
                f'<host type="HostSystem">{self.host_moref(h)}</host>' for h in gr.get("hosts", [])
            )
            out.append(f'<group xsi:type="ClusterHostGroup"><name>{escape(gr["name"])}</name>{hs}</group>')
        out.append("</val>")
        return "".join(out)

    def synthetic_objects(self, obj_type):
        """Liefert `[(moref, type, {prop: val_xml})]` aus der Topologie."""
        objs = []
        s = lambda v: f'<val xsi:type="xsd:string">{escape(str(v))}</val>'  # noqa: E731
        if obj_type == "Datacenter":
            objs.append((DC_MOREF, "Datacenter", {"name": s(self.topo.get("datacenter", "DC-Lab"))}))
        clusters = self.topo.get("clusters", [])
        host_cluster = {}
        for i, c in enumerate(clusters):
            for h in c.get("hosts", []):
                host_cluster[h] = self.cluster_moref(i)
        if obj_type == "ClusterComputeResource":
            for i, c in enumerate(clusters):
                hosts = "".join(
                    f'<ManagedObjectReference type="HostSystem">{self.host_moref(h)}</ManagedObjectReference>'
                    for h in c.get("hosts", [])
                )
                objs.append((self.cluster_moref(i), obj_type, {
                    "name": s(c["name"]),
                    "host": f'<val xsi:type="ArrayOfManagedObjectReference">{hosts}</val>',
                    "configurationEx": self.cluster_config_ex(c),
                }))
        if obj_type == "HostSystem":
            for name in self.hosts:
                parent = host_cluster.get(name)
                ptype = "ClusterComputeResource" if parent else "ComputeResource"
                objs.append((self.host_moref(name), obj_type, {
                    "name": s(name),
                    "parent": f'<val type="{ptype}" xsi:type="ManagedObjectReference">'
                              f'{parent or "domain-s-" + name}</val>',
                }))
        if obj_type == "DistributedVirtualPortgroup":
            for pg in self.topo.get("dvs_portgroups", []):
                objs.append((pg["key"], obj_type, {"key": s(pg["key"]), "name": s(pg["name"])}))
        return objs

    def render(self, objs, paths):
        parts = []
        for mo, typ, props in objs:
            ps = "".join(
                f"<propSet><name>{p}</name>{v}</propSet>" for p, v in props.items() if p in paths
            )
            parts.append(f'<objects><obj type="{typ}">{escape(mo)}</obj>{ps}</objects>')
        return envelope(
            '<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>'
            + "".join(parts)
            + "</returnval></RetrievePropertiesExResponse>"
        )

    # ---------------- Dispatch ----------------
    def handle(self, body, cookie):
        name = method_name(body)
        if name == "RetrieveServiceContent":
            return 200, envelope(
                '<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>'
                f'<rootFolder type="Folder">{ROOT_FOLDER}</rootFolder>'
                '<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>'
                '<viewManager type="ViewManager">ViewManager</viewManager>'
                "<about><name>VMware vCenter Server (zerolog lab mock)</name>"
                f"<fullName>zerolog-migrate vCenter LAB MOCK {self.topo.get('version', '8.0.3')}</fullName>"
                f"<version>{self.topo.get('version', '8.0.3')}</version><build>0</build>"
                "<apiType>VirtualCenter</apiType>"
                f"<apiVersion>{self.topo.get('api_version', '8.0.3.0')}</apiVersion>"
                f"<instanceUuid>{self.topo.get('instance_uuid', 'lab-mock-vcenter-0001')}</instanceUuid>"
                "</about>"
                '<sessionManager type="SessionManager">SessionManager</sessionManager>'
                "</returnval></RetrieveServiceContentResponse>"
            ), None
        if name == "Login":
            user = tag_text(body, "userName") or ""
            pw = tag_text(body, "password") or ""
            if user != self.user or not secrets.compare_digest(pw, self.password):
                return 500, fault("InvalidLogin", "Cannot complete login due to an incorrect user name or password."), None
            token = secrets.token_hex(16)
            with self.lock:
                self.sessions.add(token)
            return 200, envelope(
                '<LoginResponse xmlns="urn:vim25"><returnval><key>lab</key>'
                f"<userName>{escape(user)}</userName></returnval></LoginResponse>"
            ), f'vmware_soap_session="{token}"; Path=/; HttpOnly; Secure'
        token = (re.search(r'vmware_soap_session="?([0-9a-f]+)', cookie or "") or [None, None])[1]
        if token not in self.sessions:
            return 500, fault("NotAuthenticated", "The session is not authenticated."), None
        if name == "Logout":
            with self.lock:
                self.sessions.discard(token)
            return 200, envelope('<LogoutResponse xmlns="urn:vim25"/>'), None
        if name == "CreateContainerView":
            ty = tag_text(body, "type")
            vid = f"session[lab]{secrets.token_hex(4)}"
            with self.lock:
                self.views[vid] = ty
            return 200, envelope(
                f'<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">'
                f"{vid}</returnval></CreateContainerViewResponse>"
            ), None
        if name == "DestroyView":
            with self.lock:
                self.views.pop(moref_of(body, "ContainerView") or "", None)
            return 200, envelope('<DestroyViewResponse xmlns="urn:vim25"/>'), None
        if name == "RetrievePropertiesEx" and moref_of(body, "ContainerView"):
            ty = self.views.get(moref_of(body, "ContainerView"))
            paths = re.findall(r"<pathSet>([^<]+)</pathSet>", body)
            if ty == "VirtualMachine":
                propset = re.search(r"<propSet>.*?</propSet>", body, re.S).group(0)
                objs = []
                for host in self.hosts.values():
                    objs += self.esxi_vm_objects(host, propset)
                return 200, envelope(
                    '<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>'
                    + "".join(objs) + "</returnval></RetrievePropertiesExResponse>"
                ), None
            return 200, self.render(self.synthetic_objects(ty), paths), None
        if name == "ContinueRetrievePropertiesEx":
            return 200, envelope('<ContinueRetrievePropertiesExResponse xmlns="urn:vim25"/>'), None
        # Alles mit VM-/Lease-/Task-Bezug an den besitzenden ESXi-Host weiterreichen.
        host = self.owner_of(body)
        if host:
            status, xml = host.call(self.rewrite_request(host, self.inner_of(body)))
            return status, self.rewrite_response(host, xml), None
        return 500, fault("NotImplemented", f"lab mock: {name} nicht unterstuetzt"), None


def make_handler(facade):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Keine Bodies/Cookies loggen (Passwoerter im Login-Body).
            sys.stderr.write("vcenter-mock: %s\n" % (fmt % args))

        def do_GET(self):
            m = re.match(r"^/nfc-proxy/([^/]+)(/nfc/.+)$", self.path)
            host = facade.hosts.get(m.group(1)) if m and facade.nfc_proxy else None
            if not host:
                self.send_error(404)
                return
            host.ensure_login()
            conn = http.client.HTTPSConnection(host.host, host.port, context=host._ctx(),
                                               timeout=600)
            conn.request("GET", m.group(2), headers={"Cookie": host.cookie or ""})
            resp = conn.getresponse()
            self.send_response(resp.status)
            length = resp.getheader("Content-Length")
            self.send_header("Content-Type", "application/octet-stream")
            if length:
                self.send_header("Content-Length", length)
            else:
                self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)
            conn.close()

        def do_POST(self):
            if self.path.rstrip("/") != "/sdk":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace")
            try:
                status, xml, set_cookie = facade.handle(body, self.headers.get("Cookie"))
            except Exception as exc:  # noqa: BLE001 - Lab: Fehler als SOAP-Fault melden
                status, xml, set_cookie = 500, fault("SystemError", f"lab mock: {exc}"), None
            data = xml.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            if set_cookie:
                self.send_header("Set-Cookie", set_cookie)
            self.end_headers()
            self.wfile.write(data)

    return Handler


def main():
    ap = argparse.ArgumentParser(description="vCenter LAB MOCK (kein vCenter) fuer zerolog-migrate")
    ap.add_argument("--listen", default="0.0.0.0:8443")
    ap.add_argument("--cert", required=True, help="PEM-Zertifikat (z. B. per openssl erzeugt)")
    ap.add_argument("--key", required=True, help="PEM-Schluessel")
    ap.add_argument("--topology", required=True, help="JSON mit Datacenter/Cluster/HA/DRS")
    ap.add_argument("--user", default="administrator@vsphere.local", help="Facade-Login")
    ap.add_argument("--password-file", required=True, help="Datei mit Facade-Passwort")
    ap.add_argument("--esxi", action="append", default=[], required=True,
                    help="name=https://ip,user,passfile[,sha256=FINGERPRINT] (mehrfach)")
    ap.add_argument("--esxi-insecure", action="store_true",
                    help="ESXi-Zertifikate nicht pruefen (nur Lab; besser sha256=... pinnen)")
    ap.add_argument("--nfc-proxy", action="store_true",
                    help="Disk-Downloads ueber den Mock leiten (nur falls ESXi-NFC das "
                         "ESXi-Session-Cookie verlangt; testet dann KEINEN Host-Redirect)")
    ap.add_argument("--public-host", help="host:port, unter dem Clients den Mock erreichen "
                                          "(fuer --nfc-proxy; Standard: --listen)")
    args = ap.parse_args()

    facade = Facade(args)
    host, port = args.listen.rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), make_handler(facade))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"vCenter LAB MOCK auf https://{args.listen}/sdk (ESXi: {', '.join(facade.hosts)})",
          file=sys.stderr)
    srv.serve_forever()


if __name__ == "__main__":
    main()
