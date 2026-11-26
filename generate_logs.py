import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

def generate(path):
    start = datetime(2026,1,1,tzinfo=timezone.utc)
    rows=[]
    for i in range(1000):
        rows.append([(start+timedelta(minutes=i)).isoformat(),f'192.0.2.{i%100+1}',f'user{i%50}', 'failure' if i%10==0 else 'success'])
    for j in range(10):
        for k in range(7):
            rows.append([(start+timedelta(minutes=j*20,seconds=k*20)).isoformat(),f'198.51.100.{j+1}',f'demo{j}', 'failure' if k<6 else 'success'])
    rows.append(['invalid','bad-ip','demo','failure'])
    with open(path,'w',newline='') as f:
        w=csv.writer(f); w.writerow(['timestamp','ip','user','outcome']); w.writerows(rows)
if __name__=='__main__': generate(Path(__file__).resolve().parent/'security_logs.csv')
