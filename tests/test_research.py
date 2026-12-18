import tempfile,unittest,sys,os,json,shutil,subprocess
from pathlib import Path
from everarcade_research import build,replay,verify_bundle
from everarcade_research.core import canonical,parse,sha
BASE=Path(__file__).resolve().parents[1]
class TestResearch(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);s=self.root/'source';s.mkdir()
        (s/'main.py').write_text('print(42)\n')
        (s/'input.txt').write_text('input\n')
        self.bundle=self.root/'bundle'
        self.pin=build(s,self.bundle,'test.world','main.py',{'roles':{'main.py':'code','input.txt':'input'},'seed_policy':'not stochastic','description':'test','expected_exit':0},b'42\n')
    def check(self):return verify_bundle(self.bundle,self.pin)
    def mutate_manifest(self,fn):
        p=self.bundle/'manifest.json';v=parse(p.read_bytes());fn(v);b=canonical(v);p.write_bytes(b);self.pin=sha(b)
    def test_valid(self):
        self.assertEqual(self.check()['status'],'ARTIFACT_INTEGRITY_ONLY')
        self.assertEqual(replay(self.bundle,self.pin,trust_code=True)['status'],'TRUSTED_LOCAL_WORKLOAD_REPLAY_MATCH')
    def test_untrusted_exec(self):
        with self.assertRaises(ValueError):replay(self.bundle,self.pin)
    def test_bad_pin(self):
        with self.assertRaises(ValueError):verify_bundle(self.bundle,'0'*64)
    def test_changed_data(self):
        (self.bundle/'input.txt').write_text('other')
        with self.assertRaises(ValueError):self.check()
    def test_missing_data(self):
        (self.bundle/'input.txt').unlink()
        with self.assertRaises(ValueError):self.check()
    def test_added_data(self):
        (self.bundle/'unlisted').write_text('x')
        with self.assertRaises(ValueError):self.check()
    def test_symlink(self):
        p=self.bundle/'input.txt';p.unlink();p.symlink_to('main.py')
        with self.assertRaises(ValueError):self.check()
    def test_hardlink(self):
        os.link(self.bundle/'input.txt',self.bundle/'extra')
        with self.assertRaises(ValueError):self.check()
    def test_module_gap(self):
        self.mutate_manifest(lambda m:m['modules'].pop())
        with self.assertRaises(ValueError):self.check()
    def test_profile(self):
        self.mutate_manifest(lambda m:m.update(profile='native'))
        with self.assertRaises(ValueError):self.check()
    def test_traversal(self):
        self.mutate_manifest(lambda m:m['artifacts'][0].update(path='../outside'))
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_path(self):
        self.mutate_manifest(lambda m:m['artifacts'].insert(0,m['artifacts'][0]))
        with self.assertRaises(ValueError):self.check()
    def test_unsafe_json(self):
        for v in [1.2,-0.0,'é',2**53]:
            with self.assertRaises(ValueError):canonical(v)
        for b in [b'{"k":1,"k":1}',b'{"a":1} ',b'{"a":-0}']:
            with self.assertRaises(ValueError):parse(b)
    def test_wrong_runtime(self):
        p=self.bundle/'sdk-environment.json';v=parse(p.read_bytes());v['executable_sha256']='0'*64;b=canonical(v);p.write_bytes(b)
        self.mutate_manifest(lambda m:next(a for a in m['artifacts'] if a['path']==p.name).update(bytes=len(b),sha256=sha(b)))
        with self.assertRaisesRegex(ValueError,'environment mismatch'):replay(self.bundle,self.pin,trust_code=True)
    def test_wrong_stdout(self):
        p=self.bundle/'sdk-expected.stdout';b=b'99\n';p.write_bytes(b)
        self.mutate_manifest(lambda m:next(a for a in m['artifacts'] if a['path']==p.name).update(bytes=len(b),sha256=sha(b)))
        with self.assertRaisesRegex(ValueError,'stdout mismatch'):replay(self.bundle,self.pin,trust_code=True)
    def test_writes_detected(self):
        p=self.bundle/'main.py';b=b'from pathlib import Path\nPath("input.txt").write_text("changed")\nprint(42)\n';p.write_bytes(b)
        self.mutate_manifest(lambda m:next(a for a in m['artifacts'] if a['path']==p.name).update(bytes=len(b),sha256=sha(b)))
        with self.assertRaisesRegex(ValueError,'artifact mismatch'):replay(self.bundle,self.pin,trust_code=True)
    def test_js_verification(self):
        r=subprocess.run(['node',str(BASE/'interop/portable.mjs'),str(self.bundle),self.pin],check=True,capture_output=True,text=True)
        self.assertEqual(json.loads(r.stdout),self.check())
    def test_js_refuses_mutation(self):
        (self.bundle/'input.txt').write_text('corrupt')
        r=subprocess.run(['node',str(BASE/'interop/portable.mjs'),str(self.bundle),self.pin],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
if __name__=='__main__':unittest.main()
