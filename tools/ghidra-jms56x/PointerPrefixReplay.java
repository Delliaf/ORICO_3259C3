// Original W2 caller prefixes, strict XDATA and CODE events; compare native trace.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
public class PointerPrefixReplay extends GhidraScript {
    byte[] code; int checks,cases,steps,loads,reads,writes;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int p(EmulatorHelper e){return (int)e.getExecutionAddress().getOffset();}
    int b(int p){return code[p]&255;}
    int m(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    int hex(String s){return Integer.parseInt(s,16);}
    int selected(EmulatorHelper e)throws Exception{int d=r(e,"JM_DPSEL");need(d==0||d==1,"DPS");return r(e,d==0?"DPTR":"JM_DPTR1");}
    void one(EmulatorHelper e,BufferedWriter out,String line)throws Exception{
        String[] f=line.split("\\|",-1);need(f.length==8,"fixture fields");
        int idx=Integer.parseInt(f[0]),entry=hex(f[1]),stop=hex(f[2]),bank=Integer.parseInt(f[3]),sp=Integer.parseInt(f[4]),ie=Integer.parseInt(f[5]);
        byte[] ram=HexFormat.of().parseHex(f[6]);need(ram.length==256,"fixture IRAM");
        e.writeMemory(a("INTMEM",0),ram);
        e.writeRegister("PSW",bank*8);e.writeRegister("SP",sp);e.writeRegister("ACC",0);e.writeRegister("B",0);
        e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",0x7654);e.writeRegister("JM_DPSEL",0);put(e,"SFR",0xa8,ie);
        Map<Integer,Integer> x=new HashMap<>();
        if(!f[7].isEmpty())for(String q:f[7].split(",")){String[] v=q.split(":");int addr=hex(v[0]),val=hex(v[1]);x.put(addr,val);put(e,"EXTMEM",addr,val);}
        e.writeRegister(e.getPCRegister(),entry);
        int n=0;List<String> events=new ArrayList<>();
        while(p(e)!=stop&&n<20000){
            int pc=p(e),op=b(pc),addr=-1;
            if(op==0x93){addr=(selected(e)+r(e,"ACC"))&65535;need(addr<code.length,"CODE bounds");}
            if(op==0xe0){addr=selected(e);need(x.containsKey(addr),"unobserved XDATA "+Integer.toHexString(addr));need(m(e,"EXTMEM",addr)==x.get(addr),"XDATA prestate");}
            if(op==0xf0)addr=selected(e);
            need(op!=0xe2&&op!=0xe3&&op!=0xf2&&op!=0xf3,"unresolved page");
            need(e.step(monitor),"step "+Integer.toHexString(pc)+" "+e.getLastError());n++;
            if(op==0x93){need(r(e,"ACC")==b(addr),"CODE value");events.add(String.format("C%04X:%04X:%02X",pc,addr,r(e,"ACC")));loads++;}
            if(op==0xe0){need(r(e,"ACC")==x.get(addr),"XDATA value");events.add(String.format("X%04X:%04X:%02X",pc,addr,r(e,"ACC")));reads++;}
            if(op==0xf0){int val=m(e,"EXTMEM",addr);need(val==r(e,"ACC"),"XDATA write");x.put(addr,val);events.add(String.format("W%04X:%04X:%02X",pc,addr,val));writes++;}
        }
        need(p(e)==stop&&n<20000,"stop");
        need(m(e,"SFR",0xa8)==ie&&r(e,"JM_DPSEL")==0&&(r(e,"PSW")&0x18)==bank*8,"frame");
        int dp=r(e,"DPTR"),dp1=r(e,"JM_DPTR1");
        for(int i=0;i<256;i++)ram[i]=(byte)m(e,"INTMEM",i);
        out.write(String.format("%d|%04X|%d|%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X|%s|%s\n",idx,p(e),n,r(e,"ACC"),r(e,"B"),r(e,"PSW"),r(e,"SP"),dp&255,dp>>8,dp1&255,dp1>>8,r(e,"JM_DPSEL"),m(e,"SFR",0xa8),HexFormat.of().withUpperCase().formatHex(ram),String.join(",",events)));
        cases++;steps+=n;
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        String[] args=getScriptArgs();need(args.length==2,"plan/output");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Path.of(args[0])))).equals("99b5c0cf046b4d3a7bbfa75e35de2952cfe7edb1c94ce75408eb41fb974d6e6f"),"fixture identity");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[1]),StandardOpenOption.CREATE_NEW)){
            for(String line:Files.readAllLines(Path.of(args[0])))one(e,out,line);
        }finally{e.dispose();}
        println("POINTER_PREFIX_GHIDRA_PASS cases="+cases+" steps="+steps+" code="+loads+" reads="+reads+" writes="+writes+" checks="+checks);
    }
}
