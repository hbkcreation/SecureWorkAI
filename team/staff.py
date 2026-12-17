"""Read-only staff policy client and Windows policy compiler. No remote commands."""
import hashlib
import ipaddress
import json
import re
import uuid
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from .client import Client, read_profile
from .policy import valid_site

SID = re.compile(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{4,10}")
HASH = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}")
# Local sign-in, shell, accessibility, input, audio and broker dependencies.
# Never allow a whole user-writable directory.
SYSTEM = """
userinit.exe sihost.exe taskhostw.exe fontdrvhost.exe ctfmon.exe dllhost.exe
RuntimeBroker.exe ApplicationFrameHost.exe backgroundTaskHost.exe
ShellHost.exe StartMenuExperienceHost.exe TextInputHost.exe SecurityHealthSystray.exe
SearchProtocolHost.exe SearchFilterHost.exe audiodg.exe DWM.exe LockApp.exe
smartscreen.exe WerFault.exe conhost.exe TabTip.exe
""".split()
PACKAGES = """
Microsoft.Windows.StartMenuExperienceHost Microsoft.Windows.ShellExperienceHost
MicrosoftWindows.Client.CBS MicrosoftWindows.Client.Core MicrosoftWindows.Client.FileExp
Microsoft.Windows.Search Microsoft.LockApp Microsoft.AAD.BrokerPlugin
Microsoft.AccountsControl Microsoft.Windows.CloudExperienceHost
Microsoft.Win32WebViewHost Microsoft.Windows.SecHealthUI Microsoft.SecHealthUI
Microsoft.UI.Xaml.* Microsoft.VCLibs.* Microsoft.NET.Native.* Microsoft.WindowsAppRuntime.*
""".split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class PolicyClient(Client):
    def __init__(self, path):
        import ssl
        data, self.pin = read_profile(path)
        extra = json.loads(path.read_bytes())
        self.person = extra["person"]
        self.device = extra["link"]
        require(NAME.fullmatch(self.person) and HASH.fullmatch(self.device), "Invalid PC link")
        address = ipaddress.IPv4Address(data["host"])
        require(address.is_loopback or any(address in ipaddress.ip_network(block) for block in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "Expected a private server")
        self.host, self.port = str(address), data["port"]
        self.access = self.refresh = ""
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.load_verify_locations(cadata=data["certificate"])
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def fetch(self, report):
        return validate(self.request("pc_rules", report=report), self.person)


def validate(data, expected):
    require(data["person"] == expected and NAME.fullmatch(data["role"]), "Wrong policy subject")
    active = data["enabled"]
    require(type(active) is bool and isinstance(data["grants"], list), "Invalid policy")
    require(len(data["grants"]) <= 500, "Role exceeds the staff policy limit")
    apps, sites = set(), set()
    for item in data["grants"]:
        kind, target = item["kind"], item["target"]
        if kind == "app":
            require(HASH.fullmatch(target), "Invalid application hash")
            apps.add(target)
        elif kind == "site":
            require(valid_site(target), "Invalid HTTPS grant")
            u = urlsplit(target)
            require(re.fullmatch(r"[a-z0-9.-]+", u.hostname) and not u.hostname.endswith("."),
                    "Use a valid HTTPS hostname")
            # An initial dot in Edge URL filters limits this to the exact host.
            sites.add("https://." + u.hostname + ":443" + (u.path or "/"))
        else:
            raise ValueError("Unknown policy type")
    if not active or data["role"] == "administrator":
        apps.clear()
        sites.clear()
    return dict(person=expected, role=data["role"], apps=sorted(apps), sites=sorted(sites))


def make_xml(sid, mode, auth_hashes):
    """All users keep their ordinary access. Only the target SID has deny rules."""
    require(SID.fullmatch(sid) and int(sid.rsplit("-", 1)[1]) >= 1000, "Standard local SID required")
    require(mode in ("AuditOnly", "Enabled"), "Unknown enforcement mode")
    root = ET.Element("AppLockerPolicy", Version="1")

    def rule(kind, action, user, element="FilePathRule"):
        name = f"SecureWork Team {kind} {action}"
        node = ET.SubElement(collection, element, Name=name, Description="SecureWork Team staff policy",
                             Id=str(uuid.uuid5(uuid.NAMESPACE_URL, name + user)),
                             UserOrGroupSid=user, Action=action)
        return node, ET.SubElement(node, "Conditions")

    def publisher(parent, product):
        cond = ET.SubElement(parent, "FilePublisherCondition", PublisherName="*",
                             ProductName=product, BinaryName="*")
        ET.SubElement(cond, "BinaryVersionRange", LowSection="0.0.0.0", HighSection="*")

    for kind in ("Exe", "Script", "Msi", "Appx"):
        collection = ET.SubElement(root, "RuleCollection", Type=kind, EnforcementMode=mode)
        for action, user in (("Allow", "S-1-1-0"), ("Deny", sid)):
            if kind == "Appx":
                node, conditions = rule(kind, action, user, "FilePublisherRule")
                publisher(conditions, "*")
                if action == "Deny":
                    exceptions = ET.SubElement(node, "Exceptions")
                    for package in PACKAGES:
                        publisher(exceptions, package)
                continue
            node, conditions = rule(kind, action, user)
            ET.SubElement(conditions, "FilePathCondition", Path="*")
            if kind != "Exe" or action != "Deny":
                continue
            exceptions = ET.SubElement(node, "Exceptions")
            for path in [r"%WINDIR%\explorer.exe", *("%SYSTEM32%\\" + name for name in SYSTEM)]:
                ET.SubElement(exceptions, "FilePathCondition", Path=path)
            for digest, length in sorted(set(auth_hashes)):
                require(HASH.fullmatch(digest) and type(length) is int and length > 0,
                        "Invalid local AppLocker hash")
                condition = ET.SubElement(exceptions, "FileHashCondition")
                ET.SubElement(condition, "FileHash", Type="SHA256", Data="0x" + digest.upper(),
                              SourceFileName="Reviewed.exe", SourceFileLength=str(length))
    return ET.tostring(root, encoding="unicode")


def plan(policy, local, mode):
    catalog = {entry["digest"]: entry for entry in local["apps"]}
    selected = [catalog[h] for h in policy["apps"] if h in catalog]
    approved = [(entry["auth"], entry["length"]) for entry in selected]
    return dict(xml=make_xml(local["sid"], mode, approved), sites=policy["sites"],
                paths=[entry["path"] for entry in selected], missing=len(policy["apps"]) - len(selected),
                sid=local["sid"], person=policy["person"], role=policy["role"], mode=mode)


def revision(item):
    return hashlib.sha256(json.dumps(item, sort_keys=True).encode("utf8")).hexdigest()
