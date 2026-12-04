import hashlib,io,json,sys,zipfile
from pathlib import Path
from standby_sequence_witness import BASE,Timer
def run(image):
    if len(image)!=524288 or hashlib.sha256(image).hexdigest()!=BASE: raise ValueError("baseline")
    rows=[]
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        results=[]
        for threshold in (6000,18000):
            C,E,R="common_tail","expiry_boundary","returned"
            # Tuple: link, held (None retains), busy, action, expected result/count/held/armed.
            cases=[
              ("held_across_link",threshold-2,0,[
                (True,None,False,"tick",(C,threshold-1,1,True)),
                (False,None,False,"tick",(C,threshold-1,1,True)),
                (True,None,False,"tick",(C,threshold-1,1,True)),
                (True,0,False,"tick",(E,threshold,1,True))]),
              ("clear_while_detached_busy_rejoin",threshold-1,1,[
                (False,0,False,"tick",(C,threshold-1,0,True)),
                (True,None,True,"tick",(C,threshold-1,0,True)),
                (True,None,True,"tick",(C,threshold-1,0,True)),
                (True,None,False,"tick",(E,threshold,1,True))]),
              ("disarm_rearm_while_detached",threshold-1,1,[
                (False,None,False,"disarm",(R,0,1,False)),
                (False,None,False,"rearm",(R,0,1,True)),
                (True,None,False,"tick",(C,0,1,True)),
                (True,0,False,"tick",(C,1,1,True))]),
              ("disabled_helper_during_detach",threshold-1,0,[
                (False,None,False,"disable",(C,threshold-1,0,True)),
                (False,None,False,"disarm",(R,threshold-1,0,True)),
                (False,None,False,"rearm",(R,threshold-1,0,True)),
                (True,None,False,"enable",(E,threshold,1,True))]),
              ("busy_before_detach",threshold-2,0,[
                (True,None,True,"tick",(C,threshold-1,1,True)),
                (False,0,True,"tick",(C,threshold-1,0,True)),
                (True,None,True,"tick",(C,threshold-1,0,True)),
                (True,None,False,"tick",(E,threshold,1,True))])
            ]
            for name,count,held,actions in cases:
                t=Timer(code,threshold,count=count,latch=held)
                trace=[]
                for link,held,busy,action,want in actions:
                    t.x[0x0002]=16*int(link)
                    if held is not None:t.x[0x7e24]=held
                    t.bits[0x10]=busy
                    if action=="disable":t.bits[0x1a]=False
                    if action=="enable":t.bits[0x1a]=True
                    outcome=t.run(0xd921 if action=="disarm" else 0xd912) if action in ("disarm","rearm") else t.tick()
                    got=(outcome,t.count,t.x[0x7e24],bool(t.bits[0x1b]))
                    if got!=want:raise AssertionError((name,action,got,want))
                    trace.append(got)
                results.append(dict(name=name,threshold=threshold,trace=trace,instructions=t.steps))
        rows.append(results)
    if rows[0]!=rows[1]:raise AssertionError("views differ")
    return dict(baseline=BASE,views=2,histories_per_view=len(rows[0]),transitions_per_view=sum(len(r["trace"]) for r in rows[0]),instructions_per_view=sum(r["instructions"] for r in rows[0]),histories=rows[0],scope="synthetic link/busy/policy/latch observations and retained original timer prefix only")
def main():
    archive=Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(archive).hexdigest()!="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311":raise ValueError("archive")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        if z.testzip() is not None:raise ValueError("CRC")
        items={Path(i.filename).name:i for i in z.infolist() if i.file_size==524288}
        if set(items)!={"orico_spi_1.bin","orico_spi_2.bin"}:raise ValueError("members")
        a,b=[z.read(items[n]) for n in sorted(items)]
    if a!=b:raise ValueError("copies")
    one,two=run(a),run(b)
    if one!=two:raise AssertionError("copies differ")
    try:run(bytes([a[0]^1])+a[1:])
    except ValueError:pass
    else:raise AssertionError("changed input accepted")
    print(json.dumps(one,sort_keys=True,separators=(",",":")))
if __name__=="__main__":main()
