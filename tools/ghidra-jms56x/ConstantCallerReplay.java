// Read-only logical original, actual CALL + bounded callee + first consumer.
// All memory and CPU inputs are synthetic, no device access.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class ConstantCallerReplay extends GhidraScript {
    static final Map<String,String> HASHES=Map.of("w1b0","1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac","w2","2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54");
    static final Map<String,Integer> SIZES=Map.of("w1b0",44540,"w2",0xdf65);
    static final Map<String,Integer> SITES=Map.of("w1b0",9,"w2",4);
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(String sp,int pc){return currentProgram.getAddressFactory().getAddressSpace(sp).getAddress(pc);}
    int r(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int pc(EmulatorHelper e){return (int)e.getExecutionAddress().getOffset();}
    int read(EmulatorHelper e,String sp,int p){return e.readMemoryByte(a(sp,p))&255;}
    void step(EmulatorHelper e)throws Exception{need(e.step(monitor),"emulator step: "+e.getLastError());}
    public void run()throws Exception{
        need(isRunningHeadless(),"headless only");
        String[] args=getScriptArgs();need(args.length==3,"plan hash output");
        Path plan=Path.of(args[0]);byte[] planBytes=Files.readAllBytes(plan);need(sha(planBytes).equals(args[1]),"plan identity");
        List<String> rows=Files.readAllLines(plan);String[] h=rows.get(0).split("\\t");String v=h[1];boolean w2=v.equals("w2");
        need(h.length==4&&h[0].equals("H")&&HASHES.containsKey(v)&&h[2].equals(HASHES.get(v))&&Integer.parseInt(h[3])==SITES.get(v)&&rows.size()==SITES.get(v)+1,"plan header");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-"+(w2?"W2":"W1")+"-alu-experimental"),"profile");
        byte[] code=new byte[SIZES.get(v)];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length&&sha(code).equals(h[2]),"original identity");
        int cases=0,steps=0;Set<Integer> sites=new TreeSet<>();
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(BufferedWriter o=Files.newBufferedWriter(Path.of(args[2]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            o.write("call\tbank\tdps\tseed\tcarry\tstatus\tvalue\tconsumer_pc\tconsumer_effect\tsteps\n");
            for(String line:rows.subList(1,rows.size())){
                String[] f=line.split("\\t");need(f.length==5,"site row");
                int call=Integer.parseInt(f[0]),target=Integer.parseInt(f[1]),ret=Integer.parseInt(f[2]),value=Integer.parseInt(f[4]);String loc=f[3];
                need(sites.add(call)&&call>=0&&target>=0&&target<code.length&&ret+2<code.length,"site identity");
                int opcode=code[call]&255,n=opcode==0x12?3:(opcode&31)==17?2:0;
                need(n>0&&ret==call+n,"call size");
                int dst=n==3?((code[call+1]&255)<<8)|(code[call+2]&255):(ret&0xf800)|((opcode&0xe0)<<3)|(code[call+1]&255);
                int consumer=code[ret]&255;
                need(dst==target&&(w2?loc.equals("CY")&&(value==0||value==128)&&(consumer==0x40||consumer==0x50):loc.equals("ACC")&&value>=0&&value<=255&&(consumer==0xf0||consumer==0xf5)),"call and consumer shape");
                for(int bank=0;bank<4;bank++)for(int dps=0;dps<(w2?2:1);dps++)for(int seed:new int[]{0,0x35,0x80,0xff})for(int carry=0;carry<2;carry++){
                    monitor.checkCancelled();
                    byte[] ram=new byte[256],sfr=new byte[256],xd=new byte[65536];
                    for(int i=0;i<256;i++){ram[i]=(byte)(seed*29+i*17+(i>>2));sfr[i]=(byte)(seed^i^0x5a);}
                    for(int i=0;i<xd.length;i++)xd[i]=(byte)(seed+i*3+(i>>8));
                    e.writeMemory(a("INTMEM",0),ram);e.writeMemory(a("SFR",0),sfr);e.writeMemory(a("EXTMEM",0),xd);
                    e.writeRegister("ACC",seed);e.writeRegister("B",(seed*3+0x73)&255);
                    e.writeRegister("PSW",0x66|bank*8|carry*128|(Integer.bitCount(seed)&1));
                    e.writeRegister("SP",0xa0);e.writeRegister("DPTR",(0x1234+seed*257)&65535);
                    if(w2){e.writeRegister("JM_DPTR1",(0x4321+seed*113)&65535);e.writeRegister("JM_DPSEL",dps);}
                    e.writeRegister(e.getPCRegister(),call);
                    step(e);int used=1;
                    need(pc(e)==target&&r(e,"SP")==0xa2&&read(e,"INTMEM",0xa1)==(ret&255)&&read(e,"INTMEM",0xa2)==ret>>8,"actual CALL frame");
                    while(pc(e)!=ret&&used<130){step(e);used++;}
                    need(pc(e)==ret&&r(e,"SP")==0xa0,"actual RET frame");
                    int got=w2?r(e,"PSW")&128:r(e,"ACC")&255;need(got==value,"constant result mismatch");
                    int next,effect;
                    if(w2){
                        boolean take=consumer==0x40?value!=0:value==0;
                        next=(ret+2+(take?code[ret+1]:0))&65535;step(e);effect=take?1:0;
                    }else if(consumer==0xf0){
                        int addr=r(e,"DPTR")&65535;next=ret+1;step(e);effect=read(e,"EXTMEM",addr);need(effect==value,"MOVX consumer");
                    }else{
                        int addr=code[ret+1]&255;need(addr<128,"direct IRAM only");next=ret+2;step(e);effect=read(e,"INTMEM",addr);need(effect==value,"MOV direct consumer");
                    }
                    used++;need(pc(e)==next,"consumer continuation");
                    o.write(call+"\t"+bank+"\t"+dps+"\t"+seed+"\t"+carry+"\tpass\t"+got+"\t"+next+"\t"+effect+"\t"+used+"\n");
                    cases++;steps+=used;
                }
            }
        }finally{e.dispose();}
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a("CODE",0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
        need(cases==SITES.get(v)*4*(w2?2:1)*4*2,"coverage");
        println("CONSTANT_CALLER_GHIDRA_PASS view="+v+" sites="+sites.size()+" cases="+cases+" steps="+steps+" code_unchanged=true");
    }
}
