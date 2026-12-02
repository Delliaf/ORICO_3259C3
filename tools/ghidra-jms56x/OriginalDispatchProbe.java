// Execute original logical CODE, not annotated control-flow overrides.
// Owner-local verified input only; logs contain aggregate counts.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

public class OriginalDispatchProbe extends GhidraScript {
    int checks=0,steps=0,copies=0,switches=0,callbacks=0;
    Address a(String s,long x){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(x);}
    int n(String s){return Integer.parseInt(s);}
    void check(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    boolean banked(){return currentProgram.getLanguageID().toString().contains("-alu-experimental");}
    void set(EmulatorHelper e,String s,int x){
        if(banked()&&s.matches("R[0-7]"))e.writeMemory(a("INTMEM",(reg(e,"PSW")&0x18)+(s.charAt(1)-'0')),new byte[]{(byte)x});
        else e.writeRegister(s,x);
    }
    void reset(EmulatorHelper e,int pc,int dp,int key){
        set(e,"SP",0xa0);set(e,"PSW",0);set(e,"DPTR",dp);set(e,"JM_DPSEL",0);set(e,"JM_DPTR1",0);
        set(e,"ACC",key&255);set(e,"B",key>>8);
        for(int i=0;i<8;i++)set(e,"R"+i,0);
        e.writeRegister(e.getPCRegister(),pc);
    }
    void runTo(EmulatorHelper e,int target,int start)throws Exception{
        for(int i=0;i<2000;i++){
            if(e.getExecutionAddress().equals(a("CODE",target)))return;
            if(!e.step(monitor))throw new Exception(String.format("P-code failure case %04X at %s: %s",start,e.getExecutionAddress(),e.getLastError()));
            steps++;
        }
        throw new Exception(String.format("instruction budget at %04X -> %04X",start,target));
    }
    void hash(String expected,int size)throws Exception{
        byte[] b=new byte[size];
        check(currentProgram.getMemory().getBytes(a("CODE",0),b)==size,"CODE read");
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)).equals(expected),"CODE hash mismatch");
    }
    void stackProbe(EmulatorHelper e,int pc,int expected)throws Exception{
        set(e,"SP",0x9a);e.writeMemory(a("SFR",0x81),new byte[]{(byte)0x9a});
        e.writeRegister(e.getPCRegister(),pc);
        check(e.step(monitor),"SP instruction failed: "+e.getLastError());steps++;
        check(e.getExecutionAddress().equals(a("CODE",pc+3)),"SP next PC");
        int sp=reg(e,"SP"), direct=e.readMemoryByte(a("SFR",0x81))&255;
        println(String.format("ORIGINAL_SP_PROBE pc=%04X expected=%02X register=%02X backing=%02X match=%s",pc,expected,sp,direct,sp==expected));
        if(banked()||currentProgram.getLanguageID().toString().contains("-SP-experimental")) check(sp==expected,"fixed SP alias mismatch");
    }
    public void run()throws Exception{
        String[] args=getScriptArgs();
        if(args[0].equals("w1")){
            hash(args[1],n(args[2]));
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try{stackProbe(e,Integer.decode(args[3]),Integer.decode(args[4]));}finally{e.dispose();}
            println("ORIGINAL_W1_PROBE_PASS checks="+checks+" steps="+steps);return;
        }
        check(Set.of("8051:BE:16:JMS56x-W2-experimental","8051:BE:16:JMS56x-W2-SP-experimental","8051:BE:16:JMS56x-W2-alu-experimental").contains(currentProgram.getLanguageID().toString()),"strict W2 profile required");
        List<String> rows=Files.readAllLines(Path.of(args[1]));
        String[] h=rows.get(0).split("\t");check(h[0].equals("H"),"missing identity");hash(h[1],n(h[2]));
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(String line:rows.subList(1,rows.size())){
                String[] f=line.split("\t",-1);
                int p=n(f[1]);
                if(f[0].equals("C")){
                    int start=n(f[2]),end=n(f[3]);
                    for(int dest:new int[]{0x1234,0xfffc,0xffff}){
                        reset(e,p,dest,0);
                        byte[] bytes=new byte[4];currentProgram.getMemory().getBytes(a("CODE",start),bytes);
                        for(int i=0;i<4;i++)e.writeMemory(a("EXTMEM",(dest+i)&65535),new byte[]{(byte)(bytes[i]^255)});
                        runTo(e,end,p);
                        check(reg(e,"SP")==0xa0,"copy SP");
                        for(int i=0;i<4;i++)check(e.readMemoryByte(a("EXTMEM",(dest+i)&65535))==bytes[i],"copy bytes");
                        copies++;
                    }
                }else if(f[0].equals("S")){
                    int width=n(f[5]),fallback=n(f[6]);
                    TreeMap<Integer,Integer> map=new TreeMap<>();
                    for(String x:f[7].split(",")){String[] kv=x.split(":");map.put(n(kv[0]),n(kv[1]));}
                    int absent=0;while(map.containsKey(absent))absent++;
                    check(absent<(1<<width),"default key");
                    map.put(absent,fallback);
                    for(var item:map.entrySet()){
                        reset(e,p,0,item.getKey());
                        runTo(e,item.getValue(),p);
                        check(reg(e,"SP")==0xa0,"switch SP");
                        switches++;
                    }
                }else if(f[0].equals("D")){
                    String[] pair=f[4].split(":");
                    int hi=Integer.parseInt(pair[0],16),lo=Integer.parseInt(pair[1],16);
                    for(String t:f[5].split(",")){
                        int target=n(t);
                        reset(e,p-10,0,0x55);
                        e.writeMemory(a("INTMEM",hi),new byte[]{(byte)(target>>8),(byte)target});
                        runTo(e,target,p);
                        check(reg(e,"SP")==0xa0+(f[3].equals("LCALL")?2:0),"callback SP");
                        check(reg(e,"ACC")==0,"callback ACC");
                        check(reg(e,"DPTR")==target,"callback DPTR");
                        callbacks++;
                    }
                }
            }
            stackProbe(e,0xcf52,0x6f);
        }finally{e.dispose();}
        check(copies==51 && switches==51 && callbacks==255,"case counts");
        println("ORIGINAL_W2_PROBE_PASS copies="+copies+" switches="+switches+" callbacks="+callbacks+" checks="+checks+" steps="+steps);
    }
}
