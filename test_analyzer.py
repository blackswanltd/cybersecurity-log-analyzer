import unittest, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from analyzer import detect, parse, analyze
from generate_logs import generate

class Tests(unittest.TestCase):
    def events(self,n,spacing=10):
        t=datetime(2026,1,1,tzinfo=timezone.utc)
        return [(t+timedelta(seconds=i*spacing),'192.0.2.1','a','failure') for i in range(n)]
    def test_threshold(self): self.assertEqual(len(detect(self.events(5))),1)
    def test_below_threshold(self): self.assertEqual(detect(self.events(4)),[])
    def test_expired_window(self): self.assertEqual(detect(self.events(5,120)),[])
    def test_success(self):
        e=self.events(5); t,i,u,_=e[-1]; e.append((t+timedelta(seconds=1),i,u,'success'))
        self.assertEqual(detect(e)[-1]['severity'],'high')
    def test_invalid_ip(self):
        with self.assertRaises(ValueError): parse(dict(timestamp='2026-01-01T00:00:00+00:00',ip='bad',user='a',outcome='failure'))
    def test_isolation(self):
        e=self.events(4); t,i,u,o=e[-1]; e.append((t,i,'b',o)); self.assertEqual(detect(e),[])
    def test_integration(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'logs.csv'; generate(p); r=analyze(p,d)
            self.assertEqual((r['processed'],r['valid'],r['rejected'],r['alerts'],r['high']),(1071,1070,1,20,10))
if __name__=='__main__': unittest.main()
