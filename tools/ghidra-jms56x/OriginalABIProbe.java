// Original W2 helper contracts under dynamic banked ALU and bounded bank0 analysis.
// All memory supplied by test fixtures, no physical bus or real device.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
public class OriginalABIProbe extends GhidraScript {
    int checks=0,steps=0,reads=0,writes=0,copies=0,traps=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    void set(EmulatorHelper e,String s,int x){e.writeRegister(s,x);}
    int get(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    void rn(EmulatorHelper e,int bank,int n,int v){put(e,"INTMEM",bank*8+n,v);}
    void start(EmulatorHelper e,int entry,int bank,int acc,int dp){
        set(e,"SP",0xa2);set(e,"ACC",acc);set(e,"B",0x73);set(e,"PSW",0x80|bank*8|(Integer.bitCount(acc)&1));
        set(e,"DPTR",dp);set(e,"JM_DPTR1",0x7654);set(e,"JM_DPSEL",0);
        for(int i=0;i<32;i++)put(e,"INTMEM",i,i^0x55);
        put(e,"INTMEM",0xa1,0x65);put(e,"INTMEM",0xa2,0xdf);
        e.writeRegister(e.getPCRegister(),entry);
    }
    void runTo(EmulatorHelper e,int bank,int trap)throws Exception{
        for(int i=0;i<8192;i++){
            int pc=(int)e.getExecutionAddress().getOffset();
            if(trap!=0&&pc==trap){
                check(!e.step(monitor)&&e.getLastError().contains("jms_paged_movx_"),"unknown page trap");
                traps++;return;
            }
            if(pc==0xdf65){
                check(trap==0&&reg(e,"SP")==0xa0,"return or stack mismatch");
                check((reg(e,"PSW")&0x18)==bank*8,"changed bank");
                check((reg(e,"PSW")&1)==(Integer.bitCount(reg(e,"ACC"))&1),"parity");
                for(int n=0;n<32;n++)if(n/8!=bank)check(get(e,"INTMEM",n)==(n^0x55),"inactive register bank changed");
                return;
            }
            if(!e.step(monitor))throw new Exception("P-code failure "+e.getExecutionAddress()+" "+e.getLastError());steps++;
        }
        throw new Exception("budget");
    }
    void read(EmulatorHelper e,int bank,int type,int addr,int value,byte[] code)throws Exception{
        start(e,0x59f7,bank,0xa5,0x1111);
        rn(e,bank,3,type);rn(e,bank,2,addr>>8);rn(e,bank,1,addr&255);
        put(e,"INTMEM",addr&255,value);put(e,"EXTMEM",addr,value^0xff);
        runTo(e,bank,type==0xfe?0x5a07:0);
        if(type!=0xfe){
            int expected=type==0?value:type==1?value^255:code[addr]&255;
            check(reg(e,"ACC")==expected,"typed read value");
        }
        reads++;
    }
    void write(EmulatorHelper e,int bank,int type,int base,int off,int value)throws Exception{
        start(e,0x5a10,bank,value,off);
        rn(e,bank,3,type);rn(e,bank,2,base>>8);rn(e,bank,1,base&255);
        int target=(base+off)&65535,low=target&255,old=value^255;
        put(e,"INTMEM",low,old);put(e,"EXTMEM",target,old);
        put(e,"EXTMEM",(target-1)&65535,0x6a);put(e,"EXTMEM",(target+1)&65535,0xa6);
        runTo(e,bank,type==0xfe?0x5a30:0);
        if(type!=0xfe){
            check(get(e,"INTMEM",low)==(type==0?value:old),"typed IRAM write");
            check(get(e,"EXTMEM",target)==(type==1?value:old),"typed XDATA write");
            check(get(e,"EXTMEM",(target-1)&65535)==0x6a&&get(e,"EXTMEM",(target+1)&65535)==0xa6,"write neighbor");
        }
        writes++;
    }
    void copy(EmulatorHelper e,int bank,int entry,int n,int ea,byte[] code)throws Exception{
        int src=entry==0xab00?0x31f0:0x5be0,dst=entry==0xab00?0x53f0:0x3bf0,bytes=n==0?256:n;
        start(e,entry,bank,0,0);
        rn(e,bank,3,n);rn(e,bank,4,dst>>8);rn(e,bank,5,dst&255);rn(e,bank,6,src>>8);rn(e,bank,7,src&255);
        put(e,"SFR",0xa8,0x35|(ea<<7));
        for(int i=0;i<bytes;i++){
            int v=entry==0xab00?(i*17+n)&255:code[src+i]&255;
            if(entry==0xab00)put(e,"EXTMEM",src+i,v);
            put(e,"EXTMEM",dst+i,v^255);
        }
        put(e,"EXTMEM",dst-1,0x5a);put(e,"EXTMEM",dst+bytes,0xa5);
        runTo(e,bank,0);
        check(reg(e,"JM_DPSEL")==0,"selector not restored");
        check(get(e,"SFR",0xa8)==(0x35|(ea<<7)),"EA or other IE bits changed");
        for(int i=0;i<bytes;i++){
            int v=entry==0xab00?(i*17+n)&255:code[src+i]&255;
            check(get(e,"EXTMEM",dst+i)==v,"copy value");
        }
        check(get(e,"EXTMEM",dst-1)==0x5a&&get(e,"EXTMEM",dst+bytes)==0xa5,"copy neighbor");
        copies++;
    }
    public void run()throws Exception{
        String lang=currentProgram.getLanguageID().toString();
        boolean bounded=lang.equals("8051:BE:16:JMS56x-W2-b0-analysis");
        check(bounded||lang.equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong profile");
        byte[] code=new byte[0xdf65];check(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        check(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline mismatch");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        int banks=bounded?1:4;
        try{
            for(int bank=0;bank<banks;bank++){
                for(int type:new int[]{0,1,2,0xfe,0xff})for(int addr:new int[]{0x1240,0x5a80,0x00ff})for(int value:new int[]{0,0x35,0xff})
                    read(e,bank,type,addr,value,code);
                for(int type:new int[]{0,1,2,0xfe,0xff})for(int[] pair:new int[][]{{0x1240,0},{0x12f0,0x50},{0xfff0,0x50},{0x2341,0xffff},{0x8040,0x100}})
                    for(int value:new int[]{0,0x35,0xff})write(e,bank,type,pair[0],pair[1],value);
                for(int entry:new int[]{0xab00,0xab1c})for(int n:new int[]{0,1,2,17,255})for(int ea:new int[]{0,1})copy(e,bank,entry,n,ea,code);
            }
        }finally{e.dispose();}
        check(reads==45*banks&&writes==75*banks&&copies==20*banks&&traps==24*banks,"scenario count");
        println("ORIGINAL_ABI_PROBE_PASS banks="+banks+" reads="+reads+" writes="+writes+" copies="+copies+" traps="+traps+" checks="+checks+" steps="+steps);
    }
}
