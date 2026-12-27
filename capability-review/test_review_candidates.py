import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from review_candidates import *

def elf(align=16384, machine=183):
    b=bytearray(512);b[:6]=b"\x7fELF\x02\x01"
    struct.pack_into("<H",b,18,machine);struct.pack_into("<Q",b,32,64)
    struct.pack_into("<HH",b,54,56,1)
    struct.pack_into("<IIQQQQQQ",b,64,1,5,0,0,0,len(b),len(b),align)
    return bytes(b)
class CandidateTests(unittest.TestCase):
    def test_aligned(self): self.assertTrue(elf_alignment(elf(),"arm64-v8a"))
    def test_4k(self): self.assertFalse(elf_alignment(elf(4096),"arm64-v8a"))
    def test_wrong_machine(self):
        with self.assertRaises(ValueError): elf_alignment(elf(),"x86_64")
    def test_invalid_elf(self):
        with self.assertRaises(ValueError): elf_alignment(b"random","arm64-v8a")
    def test_aar_missing_abi(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.aar"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("AndroidManifest.xml",b"");z.writestr("classes.jar",b"")
                z.writestr("jni/arm64-v8a/libexample.so",elf())
            self.assertEqual(inspect_aar(p)["missing_required_abis"],["x86_64"])
    def test_aar_complete(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.aar"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("AndroidManifest.xml",b"");z.writestr("classes.jar",b"")
                z.writestr("jni/arm64-v8a/libexample.so",elf())
                z.writestr("jni/x86_64/libexample.so",elf(machine=62))
            self.assertEqual(inspect_aar(p)["missing_required_abis"],[])
    def test_pom_coordinate(self):
        with self.assertRaises(ValueError): check_pom(b'<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>wrong</groupId></project>',("a","b","c"))
if __name__=="__main__": unittest.main()
