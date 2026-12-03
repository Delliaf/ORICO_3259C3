// Original W2 local caller replay with exact ordered comparison to native ABI15.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
public class W2SelectorReplay extends GhidraScript {
    byte[] code; int cases, steps, reads, writes, loads, checks;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int m(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    int b(int p){return code[p]&255;}
    int target(int p,int key)throws Exception{
        for(;p+3<code.length;p+=3){
            if(b(p)==0&&b(p+1)==0)return b(p+2)*256+b(p+3);
            if(b(p+2)==key)return b(p)*256+b(p+1);
        }throw new Exception("table sentinel");
    }
    void event(StringBuilder s,char type,int pc,int a,int v){s.append(String.format("%c%04X:%04X:%02X,",type,pc,a,v));}
    void replay(EmulatorHelper e,BufferedWriter out,int mode,int key,int bank,int sp,int ie)throws Exception{
        byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+key);
        e.writeMemory(a("INTMEM",0),ram);
        e.writeRegister("ACC",key);e.writeRegister("B",0x53);e.writeRegister("PSW",bank*8);
        e.writeRegister("SP",sp);e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x7654);e.writeRegister("JM_DPSEL",0);
        put(e,"SFR",0xa8,ie);put(e,"SFR",0x98,0x50);put(e,"SFR",0x99,0);
        if(mode==1)put(e,"EXTMEM",0x35df,key);
        if(mode==2)e.writeMemory(a("EXTMEM",0x347a),new byte[]{(byte)key,(byte)(key^0x55),(byte)(key^0xaa),(byte)(255-key)});
        e.writeRegister(e.getPCRegister(),mode==0?0x246a:mode==1?0x48ea:0x2439);
        int n=0,polls=0,nread=0,nwrite=0,ncode=0,stop=target(mode==1?0x48f1:0x246d,key);
        StringBuilder trace=new StringBuilder();
        while(n<4096){
            int pc=(int)e.getExecutionAddress().getOffset(),op=b(pc),addr=0;
            if(pc==0xdcd9&&++polls>key%3){put(e,"SFR",0x98,m(e,"SFR",0x98)|2);polls=0;}
            if(op==0x93){addr=(r(e,"DPTR")+r(e,"ACC"))&65535;need(addr<code.length,"CODE bounds");}
            if(op==0xe0){addr=r(e,"DPTR");need(mode==1&&addr==0x35df||mode==2&&addr>=0x347a&&addr<=0x347d,"XDATA bounds");}
            need(e.step(monitor),"step "+Integer.toHexString(pc)+" "+e.getLastError());n++;
            if(op==0x93){need(r(e,"ACC")==b(addr),"CODE value");event(trace,'C',pc,addr,b(addr));ncode++;}
            if(op==0xe0){need(r(e,"ACC")==m(e,"EXTMEM",addr),"XDATA value");event(trace,'X',pc,addr,r(e,"ACC"));nread++;}
            if(pc==0xdce1){event(trace,'U',pc,0x99,m(e,"SFR",0x99));nwrite++;}
            if(pc==0x5aad)break;
        }
        int pc=(int)e.getExecutionAddress().getOffset();
        need(n<4096&&pc==stop&&r(e,"SP")==sp&&r(e,"ACC")==0&&r(e,"DPTR")==stop&&m(e,"SFR",0xa8)==ie,"target/frame");
        need(nread==(mode==0?0:mode==1?1:5)&&nwrite==(mode==2?26:0),"counts");
        for(int i=0;i<256;i++)ram[i]=(byte)m(e,"INTMEM",i);
        out.write(String.format("%d|%d|%d|%d|%d|%04X|%d|%02X%02X%02X%02X%04X%04X%02X%02X%02X%02X|%s|%s\n",mode,key,bank,sp,ie,pc,n,r(e,"ACC"),r(e,"B"),r(e,"PSW"),r(e,"SP"),r(e,"DPTR"),r(e,"JM_DPTR1"),r(e,"JM_DPSEL"),m(e,"SFR",0xa8),m(e,"SFR",0x98),m(e,"SFR",0x99),HexFormat.of().withUpperCase().formatHex(ram),trace));
        cases++;steps+=n;reads+=nread;writes+=nwrite;loads+=ncode;
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        String[] args=getScriptArgs();need(args.length==1,"output path");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW)){
            for(int mode=0;mode<2;mode++)for(int k=0;k<256;k++)replay(e,out,mode,k,k%4,(k&4)!=0?0xaf:0x5f,(k&8)!=0?0x85:5);
            int[] keys={0,28,31,32,55,98,127,140,157,161,191,194,200,239,254,255};
            for(int i=0;i<keys.length;i++)for(int j=0;j<2;j++)replay(e,out,2,keys[i],(i+j*2)%4,j!=0?0xaf:0x5f,j!=0?0x85:5);
        }finally{e.dispose();}
        println("W2_SELECTOR_GHIDRA_PASS cases="+cases+" steps="+steps+" code="+loads+" xdata="+reads+" uart="+writes+" checks="+checks);
    }
}
