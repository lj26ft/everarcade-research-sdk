import os,sys,tempfile,unittest,zipfile,stat,subprocess,json,warnings
from pathlib import Path
from everarcade_research import build,replay,verify_bundle,pack,unpack
from everarcade_research.core import canonical,parse,sha
from everarcade_research.experiment import MAX_OUTPUT
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.src=self.root/'source';self.src.mkdir();(self.src/'main.py').write_text('print(42)\n')
        self.proto={'roles':{'main.py':'code'},'description':'synthetic','seed_policy':'not stochastic','expected_exit':0}
        self.bundle=self.root/'bundle';self.pin=build(self.src,self.bundle,'synthetic','main.py',self.proto,b'42\n')
    def test_archive_roundtrip(self):
        a=self.root/'a.zip';b=self.root/'b.zip';p=pack(self.bundle,self.pin,a);q=pack(self.bundle,self.pin,b)
        self.assertEqual(a.read_bytes(),b.read_bytes());self.assertEqual(p['archiveSha256'],q['archiveSha256'])
        result=unpack(a,self.pin,self.root/'restored');self.assertEqual(result,verify_bundle(self.bundle,self.pin))
    def test_wrong_archive_pin_no_destination(self):
        a=self.root/'a.zip';pack(self.bundle,self.pin,a);d=self.root/'restored'
        with self.assertRaises(ValueError):unpack(a,'0'*64,d)
        self.assertFalse(d.exists())
    def test_traversal(self):
        a=self.root/'a.zip'
        with zipfile.ZipFile(a,'w') as z:z.writestr('../outside','bad')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
        self.assertFalse((self.root/'outside').exists())
    def test_absolute_path(self):
        a=self.root/'a.zip'
        with zipfile.ZipFile(a,'w') as z:z.writestr('/evil','bad')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
    def test_archive_symlink(self):
        a=self.root/'a.zip';i=zipfile.ZipInfo('link');i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16
        with zipfile.ZipFile(a,'w') as z:z.writestr(i,'/etc/passwd')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
    def test_archive_duplicates(self):
        a=self.root/'a.zip'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(a,'w') as z:z.writestr('data','1');z.writestr('data','2')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
    def test_archive_case_alias(self):
        a=self.root/'a.zip'
        with zipfile.ZipFile(a,'w') as z:z.writestr('Dir/a','1');z.writestr('dir/b','2')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
    def test_archive_file_dir_collision(self):
        a=self.root/'a.zip'
        with zipfile.ZipFile(a,'w') as z:z.writestr('dir','1');z.writestr('dir/b','2')
        with self.assertRaises(ValueError):unpack(a,self.pin,self.root/'restored')
    def test_archive_no_overwrite(self):
        a=self.root/'a.zip';pack(self.bundle,self.pin,a)
        with self.assertRaises(ValueError):pack(self.bundle,self.pin,a)
        with self.assertRaises(ValueError):unpack(a,self.pin,self.bundle)
    def test_build_no_overwrite(self):
        with self.assertRaises(ValueError):build(self.src,self.bundle,'test','main.py',self.proto,b'42\n')
    def test_build_overlap(self):
        with self.assertRaises(ValueError):build(self.src,self.src/'nested','test','main.py',self.proto,b'42\n')
    def test_bad_protocol_atomic(self):
        with self.assertRaises(ValueError):build(self.src,self.root/'bad','test','main.py',{**self.proto,'roles':{}},b'42\n')
        self.assertFalse((self.root/'bad').exists())
    def test_roles_mismatch(self):
        p=self.bundle/'sdk-protocol.json';v=parse(p.read_bytes());v['roles']['main.py']='input';b=canonical(v);p.write_bytes(b)
        m=self.bundle/'manifest.json';v=parse(m.read_bytes());next(a for a in v['artifacts'] if a['path']==p.name).update(bytes=len(b),sha256=sha(b));m.write_bytes(canonical(v))
        with self.assertRaises(ValueError):replay(self.bundle,sha(m.read_bytes()),trust_code=True)
    def make_run(self,source):
        (self.src/'main.py').write_text(source);d=self.root/'new';return d,build(self.src,d,'test','main.py',self.proto,b'42\n')
    def test_timeout(self):
        d,p=self.make_run('import time\ntime.sleep(30)\nprint(42)\n')
        with self.assertRaisesRegex(ValueError,'timeout'):replay(d,p,trust_code=True,timeout=1)
    def test_output_limit(self):
        d,p=self.make_run(f'print("x"*{MAX_OUTPUT+1})\n')
        with self.assertRaisesRegex(ValueError,'output limit'):replay(d,p,trust_code=True)
    def test_nonzero_exit(self):
        d,p=self.make_run('raise SystemExit(2)\n')
        with self.assertRaisesRegex(ValueError,'exit failure'):replay(d,p,trust_code=True)
    def test_cli_verify_and_refuse(self):
        def cli(*args):return subprocess.run([sys.executable,'-m','everarcade_research',*args],text=True,capture_output=True)
        r=cli('verify',str(self.bundle),'--pin',self.pin);self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)['status'],'ARTIFACT_INTEGRITY_ONLY')
        r=cli('replay',str(self.bundle),'--pin',self.pin);self.assertEqual(r.returncode,1);self.assertEqual(json.loads(r.stderr)['status'],'REFUSED')
    def test_cli_build_duplicate_key(self):
        p=self.root/'protocol.json';p.write_text('{"entry":"main.py","entry":"main.py"}');e=self.root/'expected';e.write_bytes(b'42\n')
        r=subprocess.run([sys.executable,'-m','everarcade_research','build','--source',str(self.src),'--destination',str(self.root/'bad'),'--world','test','--protocol',str(p),'--expected-stdout',str(e)],text=True,capture_output=True)
        self.assertEqual(r.returncode,1);self.assertIn('duplicate protocol key',r.stderr)
