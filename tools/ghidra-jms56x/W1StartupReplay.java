// Original W1b0 short startup calls and root-only dispatcher turn.
// Compare all modeled register/IRAM state and ordered XDATA events.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.io.*;
import java.security.*;
public class W1StartupReplay extends GhidraScript {
    static final int[] SLOTS={0xe7d9,0xe7da,0xe7db,0xe7dc,0xe7dd,0xe7de,0xe792,0xe793,0xf69d,0xf69f,0xe7c2,0xe7c3,0xf800,0xf900};
    static final int[] CALLS={0x93a5,0x93ab,0x93ae,0x93b1,0x93b4,0x93a5},TARGETS={0xa5d4,0xacd0,0xa999,0xad85,0xad8c,0xa5d4};
    static final String[] EXPECTED={"WE7DD:E7,WE7DE:D9,WE7DB:E7,WE7DC:D9,WE7D9:AD,WE7DA:A0,","WE792:AB,WE793:F1,","WF69D:32,WF69F:FA,WE7C2:AA,WE7C3:8D,","WF800:0F,","WF900:07,","WE7DD:E7,WE7DE:D9,WE7DB:E7,WE7DC:D9,WE7D9:AD,WE7DA:A0,RE7DB:E7,RE7DC:D9,RE7D9:AD,RE7DA:A0,"};
    int checks=0;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);checks++;}
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int mem(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    int pc(EmulatorHelper e){return (int)e.getExecutionAddress().getOffset();}
    void step(EmulatorHelper e,byte[] code,StringBuilder trace)throws Exception{
        int op=code[pc(e)]&255,dp=r(e,"DPTR");
        need(e.step(monitor),"step "+e.getLastError());
        if(op==0xe0||op==0xf0){
            need(Arrays.stream(SLOTS).anyMatch(x->x==dp),"unexpected XDATA address");
            trace.append(String.format("%c%04X:%02X,",op==0xe0?'R':'W',dp,op==0xe0?r(e,"ACC"):mem(e,"EXTMEM",dp)));
        }
        need(op!=0xe2&&op!=0xe3&&op!=0xf2&&op!=0xf3,"paged MOVX");
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"profile");
        byte[] code=new byte[44540];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac"),"baseline");
        String[] args=getScriptArgs();need(args.length==1,"output path");
        int cases=0,steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter out=Files.newBufferedWriter(Path.of(args[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            for(int mode=0;mode<6;mode++)for(int bank=0;bank<4;bank++)for(int stack=0;stack<4;stack++)for(int seed=0;seed<8;seed++){
                monitor.checkCancelled();int sp=new int[]{0x3f,0x5f,0x7f,0xef}[stack],v=new int[]{0,1,0x35,0x55,0x80,0xaa,0xfe,0xff}[seed];
                int call=CALLS[mode];need((code[call]&255)==0x12&&((code[call+1]&255)*256+(code[call+2]&255))==TARGETS[mode],"call identity");
                byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+v);e.writeMemory(a("INTMEM",0),ram);
                for(int i=0;i<14;i++)e.writeMemory(a("EXTMEM",SLOTS[i]),new byte[]{(byte)(i*29+v)});
                e.writeRegister("ACC",v);e.writeRegister("B",v^0x53);e.writeRegister("PSW",(v&0xe6)|(bank*8)|(Integer.bitCount(v)&1));
                e.writeRegister("SP",sp);e.writeRegister("DPTR",0x1234);e.writeMemory(a("SFR",0xa8),new byte[]{(byte)(5|((seed&1)!=0?128:0))});
                e.writeRegister(e.getPCRegister(),call);
                int n=0,peak=sp;StringBuilder trace=new StringBuilder();
                do{step(e,code,trace);n++;peak=Math.max(peak,r(e,"SP"));}while(pc(e)!=call+3&&n<64);
                need(pc(e)==call+3&&r(e,"SP")==sp&&peak==sp+2,"ordinary frame");
                if(mode==5){e.writeRegister(e.getPCRegister(),0x93c3);do{step(e,code,trace);n++;peak=Math.max(peak,r(e,"SP"));}while(pc(e)!=0x93c3&&n<128);need(pc(e)==0x93c3&&mem(e,"SFR",0xa8)==0x85,"root loop");}
                need(r(e,"SP")==sp&&peak==sp+2&&trace.toString().equals(EXPECTED[mode]),"trace/frame "+mode+" "+trace);
                StringBuilder h=new StringBuilder(),x=new StringBuilder();
                for(int i=0;i<256;i++)h.append(String.format("%02X",mem(e,"INTMEM",i)));
                for(int i:SLOTS)x.append(String.format("%02X",mem(e,"EXTMEM",i)));
                out.write(String.format("%d\t%d\t%d\t%d\t%04X\t%d\t%02X\t%02X\t%02X\t%02X\t%04X\t%02X\t%02X\t%s\t%s\t%s\n",mode,bank,stack,seed,pc(e),n,r(e,"ACC"),r(e,"B"),r(e,"PSW"),r(e,"SP"),r(e,"DPTR"),mem(e,"SFR",0xa8),peak,h,x,trace));
                cases++;steps+=n;
            }
        }finally{e.dispose();}
        println("W1_STARTUP_GHIDRA_PASS cases="+cases+" steps="+steps+" checks="+checks);
    }
}
