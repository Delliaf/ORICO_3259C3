"""Phase10 VM plus ANL A,direct; bounded W1 reset fragment execution only."""
class VM:
    def __init__(self,code,x=None,d=None,bits=None):
        self.code=code;self.x=dict(x or {});self.d=dict(d or {});self.bits=dict(bits or {});self.c=0;self.stack=[];self.ret=[];self.writes=[];self.reads=[];self.calls=[]
    def get(self,a):return self.d.get(a,0)
    def put(self,a,v):self.d[a]=v&255
    def raddr(self,r):return (self.get(0xd0)&0x18)+r
    def r(self,r):return self.get(self.raddr(r))
    def setr(self,r,v):self.put(self.raddr(r),v)
    def bit(self,k):return (self.get(k&0xf8)>>(k&7))&1 if k>=0x80 else self.bits.get(k,0)
    def setbit(self,k,v):
        if k>=0x80:self.put(k&0xf8,(self.get(k&0xf8)&~(1<<(k&7)))|(v<<(k&7)))
        else:self.bits[k]=v
    @property
    def dp(self):
        s=self.get(0x86);assert s in (0,1);a=0x82+2*s;return self.get(a)|(self.get(a+1)<<8)
    @dp.setter
    def dp(self,v):
        s=self.get(0x86);assert s in (0,1);a=0x82+2*s;self.put(a,v);self.put(a+1,v>>8)
    @property
    def a(self):return self.get(0xe0)
    @a.setter
    def a(self,v):self.put(0xe0,v)
    def run(self,start,stop=None,stub=(),limit=20000):
        p=start
        for _ in range(limit):
            at=p
            if at==stop:return ('stop',at)
            op=self.code[p];p+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def word():return b()*256+b()
            def rel(v):
                nonlocal p
                p=(p+(v if v<128 else v-256))&65535
            def add(v,carry=0):
                n=self.a+v+carry;self.a=n;self.c=int(n>255)
            if op==0:pass
            elif op==0x90:self.dp=word()
            elif op==0xe0:self.a=self.x.get(self.dp,0);self.reads.append(self.dp)
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0x93:self.a=self.code[(self.dp+self.a)&65535]
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0xe4:self.a=0
            elif op==0x74:self.a=b()
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif op==0x75:a=b();self.put(a,b())
            elif op==0x85:a=b();self.put(b(),self.get(a))
            elif op==0x05:a=b();self.put(a,self.get(a)+1)
            elif op==0x15:a=b();self.put(a,self.get(a)-1)
            elif op==0x04:self.a+=1
            elif op==0x14:self.a-=1
            elif op==0x54:self.a &= b()
            elif op==0x55:self.a &= self.get(b())
            elif op==0x44:self.a |= b()
            elif op==0x45:self.a |= self.get(b())
            elif op==0x64:self.a ^= b()
            elif op==0x65:self.a ^= self.get(b())
            elif 0x68<=op<=0x6f:self.a ^= self.r(op-0x68)
            elif op==0x24:add(b())
            elif op==0x34:add(b(),self.c)
            elif op==0x35:add(self.get(b()),self.c)
            elif 0x28<=op<=0x2f:add(self.r(op-0x28))
            elif 0x38<=op<=0x3f:add(self.r(op-0x38),self.c)
            elif 0x48<=op<=0x4f:self.a |= self.r(op-0x48)
            elif 0x78<=op<=0x7f:self.setr(op-0x78,b())
            elif 0x08<=op<=0x0f:self.setr(op-8,self.r(op-8)+1)
            elif 0x88<=op<=0x8f:self.put(b(),self.r(op-0x88))
            elif 0xa8<=op<=0xaf:self.setr(op-0xa8,self.get(b()))
            elif 0xe8<=op<=0xef:self.a=self.r(op-0xe8)
            elif 0xf8<=op<=0xff:self.setr(op-0xf8,self.a)
            elif op==0x13:
                c=self.a&1;self.a=(self.a>>1)|(self.c<<7);self.c=c
            elif op==0x33:
                c=self.a>>7;self.a=(self.a<<1)|self.c;self.c=c
            elif op==0xc4:self.a=(self.a>>4)|(self.a<<4)
            elif op==0xf4:self.a ^= 255
            elif op==0xb3:self.c ^= 1
            elif op==0xd3:self.c=1
            elif 0x58<=op<=0x5f:self.a &= self.r(op-0x58)
            elif op==0x25:add(self.get(b()))
            elif 0x98<=op<=0x9f:
                v=self.a-self.r(op-0x98)-self.c;self.a=v;self.c=int(v<0)
            elif 0xb8<=op<=0xbf:
                v=b();off=b();r=self.r(op-0xb8);self.c=int(r<v)
                if r!=v:rel(off)
            elif 0xc8<=op<=0xcf:
                r=op-0xc8;v=self.r(r);self.setr(r,self.a);self.a=v
            elif op==0xa4:v=self.a*self.get(0xf0);self.a=v;self.put(0xf0,v>>8);self.c=0
            elif op==0xc3:self.c=0
            elif op==0x94:v=self.a-b()-self.c;self.a=v;self.c=int(v<0)
            elif op==0xb4:v=b();off=b();self.c=int(self.a<v);rel(off) if self.a!=v else None
            elif 0xd8<=op<=0xdf:
                off=b();r=op-0xd8;self.setr(r,self.r(r)-1)
                if self.r(r):rel(off)
            elif op in (0x20,0x30):
                k=b();off=b()
                if bool(self.bit(k))==(op==0x20):rel(off)
            elif op in (0xc2,0xd2):self.setbit(b(),int(op==0xd2))
            elif op==0xa2:self.c=self.bit(b())
            elif op==0x92:self.setbit(b(),self.c)
            elif op in (0x40,0x50,0x60,0x70,0x80):
                off=b()
                if op==0x80 or (op==0x40 and self.c) or (op==0x50 and not self.c) or (op==0x60 and not self.a) or (op==0x70 and self.a):rel(off)
            elif op==0xc0:self.stack.append(self.get(b()))
            elif op==0xd0:self.put(b(),self.stack.pop())
            elif op==0x12:
                t=word();self.calls.append((at,t,self.r(7)))
                if t not in stub:self.ret.append(p);p=t
            elif op==0x02:p=word()
            elif op==0x22:
                if not self.ret:return ('ret',at)
                p=self.ret.pop()
            elif op==0x32:return ('reti',at)
            else:raise ValueError(f'Unsupported {op:02x} at {at:04x}')
        raise ValueError(f'limit {p:04x}')

