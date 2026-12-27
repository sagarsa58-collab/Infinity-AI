"""Read-only review of candidate AARs and benchmark wheel; no Android app changes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET

AARS = {
    "sqlcipher": ("https://repo.maven.apache.org/maven2/net/zetetic/sqlcipher-android/4.22.0/sqlcipher-android-4.22.0", "net.zetetic", "sqlcipher-android", "4.22.0"),
    "litert": ("https://dl.google.com/dl/android/maven2/com/google/ai/edge/litertlm/litertlm-android/0.21.0/litertlm-android-0.21.0", "com.google.ai.edge.litertlm", "litertlm-android", "0.21.0"),
}
MAX = 512 * 1024 * 1024
REQUIRED_ABIS = {"arm64-v8a", "x86_64"}
LM_HASH = "5daaa1973bf874005f64f28d3834b875f6886f0d6475878e6a6c821994a5286a"

def download(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent":"Infinity-AI-candidate-review/1","Accept-Encoding":"identity"})
    with urllib.request.urlopen(request, timeout=90) as response:
        if response.geturl() != url:
            raise ValueError("Unexpected Maven redirect")
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("Download exceeds limit")
    return body

def elf_alignment(data, abi):
    # Test ELF64 program header alignment only; not final APK zipalign.
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Not little-endian ELF64")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != {"arm64-v8a":183,"x86_64":62}[abi]:
        raise ValueError("ABI and ELF machine differ")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    entsize, count = struct.unpack_from("<HH", data, 54)
    if entsize < 56 or not 0 < count <= 1024 or phoff+entsize*count > len(data):
        raise ValueError("Invalid program-header table")
    loads=[]
    for n in range(count):
        typ, _, off, va, _, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", data, phoff+n*entsize)
        if typ == 1:
            if off + filesz > len(data) or filesz > memsz:
                raise ValueError("Invalid load segment")
            loads.append(align >= 16384 and align & (align-1) == 0 and (va-off)%16384 == 0)
    return bool(loads) and all(loads)

def inspect_aar(path):
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(set(names)) != len(names) or not {"AndroidManifest.xml", "classes.jar"} <= set(names):
            raise ValueError("Malformed AAR")
        libs={}
        failures=[]
        for info in z.infolist():
            match = re.fullmatch(r"jni/([^/]+)/([^/]+\.so)",info.filename)
            if not match: continue
            abi, lib = match.groups()
            libs[abi]=libs.get(abi,0)+1
            if abi in REQUIRED_ABIS:
                if info.file_size > MAX: raise ValueError("Native library exceeds limit")
                if not elf_alignment(z.read(info),abi): failures.append(abi+"/"+lib)
        return {"native_libraries_by_abi":libs,"missing_required_abis":sorted(REQUIRED_ABIS-set(libs)),
                "unaligned_16k_native_libraries":failures,"final_apk_alignment_and_runtime_unverified":True}

def check_pom(raw, coordinate):
    r=ET.fromstring(raw)
    ns={"m":"http://maven.apache.org/POM/4.0.0"}
    found=tuple(r.findtext("m:"+k,namespaces=ns) for k in ("groupId","artifactId","version"))
    if found != coordinate: raise ValueError("POM coordinates differ")
    return len(r.findall("m:dependencies/m:dependency",ns))

def review_aar(name, directory):
    base,*coordinate=AARS[name]
    pom=download(base+".pom",1024*1024)
    count=check_pom(pom,tuple(coordinate))
    data=download(base+".aar",MAX)
    sha256=hashlib.sha256(data).hexdigest()
    verified_algorithm=None
    for algorithm, digits in (("sha256",64),("sha1",40)):
        try: expected=download(base+".aar."+algorithm,4096).decode("ascii").split()[0]
        except urllib.error.HTTPError as exc:
            if exc.code == 404: continue
            raise
        if not re.fullmatch("[0-9a-fA-F]{"+str(digits)+"}",expected) or hashlib.new(algorithm,data).hexdigest()!=expected.lower():
            raise ValueError("Maven artifact checksum mismatch")
        verified_algorithm=algorithm
        break
    if not verified_algorithm: raise ValueError("No Maven checksum")
    directory.mkdir(parents=True,exist_ok=True)
    path=directory/(name+".aar"); path.write_bytes(data)
    result=inspect_aar(path)
    result.update(coordinate=":".join(coordinate),sha256=sha256,repository_checksum=verified_algorithm,
                  direct_pom_dependencies=count,signature_verified=False,approved_for_integration=False)
    print(json.dumps(result,sort_keys=True))
    return int(bool(result["missing_required_abis"] or result["unaligned_16k_native_libraries"]))

def review_lm_wheel(path):
    with path.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=LM_HASH:
            raise ValueError("LM harness wheel hash differs from reviewed PyPI hash")
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(names)!=len(set(names)): raise ValueError("Duplicate wheel members")
        ep=z.read("lm_eval-0.4.13.dist-info/entry_points.txt").decode("utf-8")
        if "lm-eval" not in ep and "lm_eval" not in ep: raise ValueError("Evaluation command missing")
        if "lm_eval/models/openai_completions.py" not in names: raise ValueError("Local model adapter absent")
    print(json.dumps({"version":"0.4.13","wheel_sha256_matched":True,"local_model_adapter_present":True,
                      "wheel_executed":False,"benchmark_requires_local_model_and_reviewed_dependencies":True}))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("candidate",choices=["sqlcipher","litert","lm-eval"])
    p.add_argument("path",type=Path)
    a=p.parse_args()
    if a.candidate=="lm-eval": review_lm_wheel(a.path)
    else: return review_aar(a.candidate,a.path)
    return 0
if __name__=="__main__": raise SystemExit(main())
