// Original W2 local CODE-read witnesses; synthetic UART readiness and call frames only.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.security.*;
public class CodeDataReplay extends GhidraScript {
    static final int[] A={0x269a,0x594d,0xb8c6,0xcc6b,0xcd5a,0xd0e0,0xd108,0xd49c,0xd7fe};
    static final int[] B={0x2440,0x25a1,0x261e,0x2666,0x343d,0x34af,0x3511,0x8658,0x9251};
    static final int[] TARGETS={0x20ad,0x20b8,0x6a99,0x3e46,0xabff,0xac00,0x59f7,0xab1c,0x308a,0xc685,0xca3c,0xcaa2,0xa178};
    byte[] code; int checks=0,steps=0,loggerCases=0,helperCases=0,codeReads=0,uartWrites=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int p(EmulatorHelper e){return (int)e.getExecutionAddress().getOffset();}
    int b(int p){return code[p]&255;}
    int m(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    void step(EmulatorHelper e)throws Exception{need(e.step(monitor),"P-code step "+e.getLastError());steps++;}
    void rn(EmulatorHelper e,int bank,int n,int v){put(e,"INTMEM",bank*8+n,v);}
    void init(EmulatorHelper e,int bank,int sp,int ie,int start,int dps,int dp1,boolean frame){
        byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+bank);
        e.writeMemory(a("INTMEM",0),ram);
        e.writeRegister("PSW",bank*8);e.writeRegister("ACC",0);e.writeRegister("B",0x35);
        e.writeRegister("DPTR",0x1234);e.writeRegister("JM_DPTR1",dp1);e.writeRegister("JM_DPSEL",dps);
        e.writeRegister("SP",sp+(frame?2:0));put(e,"SFR",0xa8,ie);put(e,"SFR",0x98,0);
        if(frame){put(e,"INTMEM",sp+1,0x65);put(e,"INTMEM",sp+2,0xdf);}
        e.writeRegister(e.getPCRegister(),start);
    }
    void logger(EmulatorHelper e,int call,int entry,int bank,int sp,int ie,int dps,int alt)throws Exception{
        int site=entry==0xd6ef?0xd6f4:0xd8b8,op=b(call);
        need((op==0x12||op==2)&&b(call-4)==0x7e&&b(call-2)==0x7f&&((b(call+1)<<8)|b(call+2))==entry,"caller identity");
        int source=dps==0?(b(call-3)<<8)|b(call-1):alt,end=source;
        while(end<code.length&&b(end)!=0)end++;
        need(end<code.length,"terminator");boolean tail=op==2;
        init(e,bank,sp,ie,call-4,dps,alt,tail);
        int reads=0,tx=0,limit=20*(end-source+3)+32,stop=tail?0xdf65:call+3;
        for(int i=0;p(e)!=stop&&i<limit;i++){
            int at=p(e);
            if(at==0xdcd9)put(e,"SFR",0x98,m(e,"SFR",0x98)|2); // explicit modeled readiness
            if(at==site){
                int dp=r(e,dps==0?"DPTR":"JM_DPTR1");
                need(r(e,"ACC")==0&&dp==source+reads&&dp<=end,"MOVC address");
                step(e);need(r(e,"ACC")==b(dp),"MOVC byte");reads++;codeReads++;continue;
            }
            if(at==0xdce1){
                int expected=tx<end-source?b(source+tx):(tx==end-source?10:13);
                need(tx<end-source+(entry==0xd6ef?2:0),"extra transmit");
                step(e);need(m(e,"SFR",0x99)==expected,"UART write");tx++;uartWrites++;continue;
            }
            step(e);
        }
        need(p(e)==stop&&reads==end-source+1&&tx==end-source+(entry==0xd6ef?2:0),"return/read/write count");
        need(r(e,"SP")==sp&&(r(e,"PSW")&0x18)==bank*8&&r(e,"JM_DPSEL")==dps&&m(e,"SFR",0xa8)==ie,"frame/bank/selector/IE");
        loggerCases++;
    }
    void helper(EmulatorHelper e,int entry,int bank,int source)throws Exception{
        int sp=0x9f,site=entry==0x59f7?0x5a0e:0xab2e;
        init(e,bank,sp,0x85,entry,0,0x7654,true);
        rn(e,bank,3,entry==0x59f7?2:1);rn(e,bank,2,source>>8);rn(e,bank,1,source);
        rn(e,bank,4,0x50);rn(e,bank,5,0);rn(e,bank,6,source>>8);rn(e,bank,7,source);
        put(e,"EXTMEM",0x5000,b(source)^255);
        int reads=0;
        for(int i=0;p(e)!=0xdf65&&i<64;i++){
            if(p(e)==site){
                int dps=r(e,"JM_DPSEL");
                need((r(e,dps==0?"DPTR":"JM_DPTR1")+r(e,"ACC"))%65536==source,"helper address");
                step(e);need(r(e,"ACC")==b(source),"helper CODE byte");reads++;codeReads++;
            }else step(e);
        }
        need(p(e)==0xdf65&&reads==1&&r(e,"SP")==sp&&r(e,"JM_DPSEL")==0&&m(e,"SFR",0xa8)==0x85,"helper frame");
        need(entry==0x59f7?r(e,"ACC")==b(source):m(e,"EXTMEM",0x5000)==b(source),"helper output");
        helperCases++;
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int bank=0;bank<4;bank++){
                for(int sp:new int[]{0x5f,0xaf})for(int ie:new int[]{5,0x85}){
                    for(int call:A)logger(e,call,0xd6ef,bank,sp,ie,0,0x7654);
                    for(int call:B)logger(e,call,0xd8b3,bank,sp,ie,0,0x7654);
                }
                // DPS1 counterexample: same literal prefix, different active DPTR.
                int alt=(b(B[1]-3)<<8)|b(B[1]-1);
                need(alt!=((b(B[0]-3)<<8)|b(B[0]-1)),"alternate source");
                logger(e,B[0],0xd8b3,bank,0x5f,0x85,1,alt);
                for(int source:TARGETS){helper(e,0x59f7,bank,source);helper(e,0xab1c,bank,source);}
            }
        }finally{e.dispose();}
        need(loggerCases==292&&helperCases==104,"scenario count");
        println("CODE_DATA_REPLAY_PASS logger="+loggerCases+" helper="+helperCases+" code_reads="+codeReads+" uart_writes="+uartWrites+" steps="+steps+" checks="+checks);
    }
}
