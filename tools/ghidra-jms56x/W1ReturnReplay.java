// W1 original return replay, logical origin 0, flat DPTR, synthetic inputs only.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class W1ReturnReplay extends GhidraScript {
    int checks=0,steps=0,cases=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    int n(String s){return Integer.parseInt(s);}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"wrong profile");
        List<String> rows=Files.readAllLines(Path.of(getScriptArgs()[0]));
        String[] h=rows.get(0).split("\t");need(h.length==4&&h[0].equals("H"),"header");
        int bank=n(h[1]);need(bank==0||bank==1,"view bank");
        int size=bank==0?44540:10236;
        byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==size,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(h[2])&&h[2].equals(bank==0?"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac":"dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac"),"baseline mismatch");
        String[] names={"ACC","B","PSW","SP","DPTR"};Set<Integer> targets=new HashSet<>();
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(String line:rows.subList(1,rows.size())){
                monitor.checkCancelled();String[] f=line.split("\t");need(f.length==10,"vector shape");
                int t=n(f[0]),seed=n(f[1]),rb=n(f[2]);
                int[] vals={seed,(seed*3+0x73)&255,(0xe6&~24)|(rb*8)|(Integer.bitCount(seed)&1),0xa2,(0x1234+seed*257)&65535};
                for(int i=0;i<names.length;i++)e.writeRegister(names[i],vals[i]);
                byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(seed*29+i*17+(i>>2));
                ram[0xa1]=(byte)size;ram[0xa2]=(byte)(size>>8);e.writeMemory(a("INTMEM",0),ram);
                byte[] sfr=new byte[256];for(int i=0;i<256;i++)sfr[i]=(byte)(seed^i^0x5a);e.writeMemory(a("SFR",0),sfr);
                byte[] xdata=new byte[65536];for(int i=0;i<xdata.length;i++)xdata[i]=(byte)(seed+i*3+(i>>8));e.writeMemory(a("EXTMEM",0),xdata);
                e.writeRegister(e.getPCRegister(),t);
                for(int i=0;i<256&&!e.getExecutionAddress().equals(a("CODE",size));i++){
                    if(!e.step(monitor))throw new Exception(String.format("W1 leaf %04X seed=%02X rb=%d at %s: %s",t,seed,rb,e.getExecutionAddress(),e.getLastError()));
                    steps++;
                }
                need(e.getExecutionAddress().equals(a("CODE",size)),"return mismatch "+Integer.toHexString(t));
                for(int i=0;i<names.length;i++){
                    String[] v=f[3+i].split("/");int expected=Integer.parseInt(v[0],16),mask=v.length==1?(i==4?65535:255):Integer.parseInt(v[1],16);
                    int got=reg(e,names[i]);
                    need((got&mask)==expected,String.format("register mismatch %04X %s seed=%02X rb=%d got=%04X expected=%04X/%04X",t,names[i],seed,rb,got,expected,mask));
                }
                byte[] rv=HexFormat.of().parseHex(f[8]),rm=HexFormat.of().parseHex(f[9]);need(rv.length==256&&rm.length==256,"RAM masks");
                for(int i=0;i<256;i++){
                    int got=e.readMemoryByte(a("INTMEM",i))&255;
                    need((got&(rm[i]&255))==(rv[i]&255),String.format("RAM mismatch %04X at %02X",t,i));
                }
                cases++;targets.add(t);
            }
        }finally{e.dispose();}
        need(cases==n(h[3]),"case count");
        println("W1_RETURN_REPLAY_PASS bank="+bank+" cases="+cases+" targets="+targets.size()+" checks="+checks+" steps="+steps);
    }
}
