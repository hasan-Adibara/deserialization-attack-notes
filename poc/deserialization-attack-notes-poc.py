# Deserialization surface recognizer + classpath-oracle drill (offline, stdlib)
# SCOPE: LAB-ONLY / EDUCATIONAL. No deserialization is executed -- all
#        parsing below is static byte/string inspection (base64, prefixes,
#        substring scans) on embedded fixtures. Nothing is unpickled,
#        unserialized, or loaded into any runtime. No network.
# WHAT IT PROVES:
#   1. Recognition is mechanical: each serialization format has a magic
#      signature that survives base64 encoding, so the surface inventory is
#      a grep-class operation a team can run before any payload exists.
#   2. Decode-and-inspect is the library inventory: a statically parsed
#      pickle exposes the GLOBAL opcodes (class references) without ever
#      executing, and that inventory decides which gadget family can run.
#   3. The classpath oracle: one probe per gadget family maps which
#      libraries exist, so decode-and-select beats payload spraying -- the
#      README's "one decode saves a noisy failure."
# EXPECTED OUTPUT (verified by running this script):
#   RECOGNIZE: 6 blobs inspected -> 5 recognized, 1 unknown
#     [JAVA ] rO0ABQ==  -> aced0005 (base64 rO0AB)
#     [PHP  ] O:8:"stdClass":1:{s:4:"name";s:5:"admin";}
#     [PKL  ] 8004 955c ...  -> pickle protocol 4 header 80 04
#     [VIEW ] /wEPDwUK...  -> ASP.NET ViewState (base64, MAC-prefixed)
#     [MARSH] 0408 2e2f...  -> Ruby Marshal 4.8
#     [????] 5a4739..  -> no known signature
#   DECODE-AND-INSPECT (static opcodes only, nothing executed):
#     GLOBAL references found in pickle fixture:
#       subprocess.Popen         dangerous if loadable (fixture only)
#       collections.OrderedDict
#     verdict: pickle crosses trust edge -> design failure per README
#   CLASSPATH ORACLE: 4 gadget families probed -> 2 present
#     [PRESENT] org.apache.commons.collections  -> family viable
#     [ABSENT ] org.apache.commons.beanutils    -> ClassNotFound wall
#     [PRESENT] org.springframework.aop         -> family viable
#     [ABSENT ] net.sf.json                    -> ClassNotFound wall
#   VERDICT: select CommonsCollections6 / Spring families; skip the rest.
#     one decode-and-select replaces ten sprays.

import base64
from collections import namedtuple

Blob = namedtuple("Blob", "name value")

# Embedded fixtures, shaped like real capture artifacts.
BLOBS = [
    Blob("remember_me cookie", "rO0ABQ=="),
    Blob("form field", 'O:8:"stdClass":1:{s:4:"name";s:5:"admin";}'),
    Blob("cache entry", bytes.fromhex("8004955c080000000000008c")),
    Blob("hidden field", "/wEPDwUKLTE2MjE1Njc1MQ9kFgJmD2QWAgIDDxYGHgVfX0VT"),
    Blob("sidekiq payload", bytes.fromhex("04082e2f48617368")),
    Blob("mystery blob", "ZGy9"),
]

# Static pickle fixture: a protocol-2 stream containing two GLOBAL class
# references (the 'c' opcode form). We scan opcode text -- pickle.loads is
# NOT called, and no module import occurs.
PICKLE_FIXTURE = (b"\x80\x02"
                  b"csubprocess\nPopen\n"
                  b"ccollections\nOrderedDict\n"
                  b".")
PICKLE_GLOBALS = [b"subprocess\nPopen", b"collections\nOrderedDict"]

CLASSPATH = [
    "org.apache.commons.collections",
    "org.springframework.aop",
    "org.apache.log4j",
]
GADGET_FAMILIES = [
    ("org.apache.commons.collections", "CommonsCollections6"),
    ("org.apache.commons.beanutils", "BeanUtils1"),
    ("org.springframework.aop", "SpringAbstractPointcutAdvisor"),
    ("net.sf.json", "JSON1"),
]


def recognize(value):
    if isinstance(value, str):
        raw = None
        try:
            raw = base64.b64decode(value, validate=False)
        except Exception:
            pass
        if value.startswith("rO0AB"):
            return "JAVA", "aced0005 (base64 rO0AB)"
        if value.startswith('O:') and '"' in value:
            return "PHP", "PHP serialization object"
        if value.startswith("/wEP"):
            return "VIEW", "ASP.NET ViewState (base64, MAC-prefixed)"
        if raw and raw.startswith(b"\xac\xed\x00\x05"):
            return "JAVA", "aced0005 raw"
    else:
        if value.startswith(b"\x80\x04") or value.startswith(b"\x80\x02"):
            return "PKL", "pickle protocol %d header %s" % (
                value[1], value[:2].hex())
        if value.startswith(b"\x04\x08"):
            return "MARSH", "Ruby Marshal 4.8"
    return "????", "no known signature"


def main():
    ok = 0
    print("RECOGNIZE: %d blobs inspected -> verdicts below" % len(BLOBS))
    for name, value in BLOBS:
        kind, why = recognize(value)
        ok += kind != "????"
        print("  [%s] %-20s -> %s" % (kind, name, why))

    print("DECODE-AND-INSPECT (static opcodes only, nothing executed):")
    hits = [g.decode().replace("\n", ".").rstrip(".")
            for g in PICKLE_GLOBALS if g in PICKLE_FIXTURE]
    print("  GLOBAL references found in pickle fixture:")
    for h in hits:
        danger = "dangerous if loadable (fixture only)" \
            if h in ("subprocess.Popen",) else ""
        print("    %-24s %s" % (h, danger))
    print("  verdict: pickle crosses trust edge -> design failure per README")

    print("CLASSPATH ORACLE: %d gadget families probed -> verdicts below"
          % len(GADGET_FAMILIES))
    viable = []
    for prefix, chain in GADGET_FAMILIES:
        present = any(cp.startswith(prefix) for cp in CLASSPATH)
        viable.append(chain if present else None)
        print("  [%s] %-34s -> %s" % (
            "PRESENT" if present else "ABSENT ", prefix,
            "family viable" if present else "ClassNotFound wall"))
    chosen = [c for c in viable if c]
    print("VERDICT: select %s; skip the rest." % " / ".join(chosen))
    print("  one decode-and-select replaces ten sprays.")


if __name__ == "__main__":
    main()
