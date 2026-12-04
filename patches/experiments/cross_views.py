"""Validate all logical code views of the exact cross-window manifest."""
def validate(stock,candidate,edits,require):
    views={(w,b):bytearray(stock.code(b,w)) for w in (1,2) for b in (0,1)}
    seen=set()
    for e in edits:
        w=1 if e["window"]=="W1" else 2 if e["window"]=="W2" else 0
        require(w in (1,2),"unknown window")
        bank=e["bank"]
        require((w==1 and type(bank) is int and bank==0) or (w==2 and bank=="both"),"bank policy")
        old=bytes.fromhex(e["expected"]);new=bytes.fromhex(e["replacement"]);off=int(e["offset"],16)
        require(0<=off and 0<len(old)==len(new) and old!=new,"edit extent")
        for b in ((0,) if w==1 else (0,1)):
            data=views[w,b]
            require(off+len(old)<=len(data) and data[off:off+len(old)]==old,"code precondition")
            span={(w,b,i) for i in range(off,off+len(old))}
            require(not span&seen,"code overlap")
            seen.update(span);data[off:off+len(new)]=new
    for (w,b),data in views.items():
        require(bytes(data)==candidate.code(b,w),"unexpected logical CODE change")
