// Original leaf execution versus known-bit abstract return predictions.
// Synthetic RAM, SFR and XDATA only; no physical device operations.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class LeafReturnReplay extends GhidraScript {
    int checks=0,steps=0,cases=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    void set(EmulatorHelper e,String s,int x){e.writeRegister(s,x);}
    int n(String s){return Integer.parseInt(s);}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"wrong profile");
        List<String> rows=Files.readAllLines(Path.of(getScriptArgs()[0]));
        String[] h=rows.get(0).split("\t");need(h[0].equals("H"),"header");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(h[1])&&h[1].equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline mismatch");
        String[] names={"ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL"};
        Set<Integer> targets=new HashSet<>();EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(String line:rows.subList(1,rows.size())){
                monitor.checkCancelled();String[] f=line.split("\t");need(f.length==13,"vector shape");
                int t=n(f[0]),seed=n(f[1]),bank=n(f[2]),dps=n(f[3]);
                int[] vals={seed,(seed*3+0x73)&255,(0xe6&~24)|(bank*8)|(Integer.bitCount(seed)&1),0xa2,(0x1234+seed*257)&65535,(0x7654-seed*129)&65535,dps};
                for(int i=0;i<names.length;i++)set(e,names[i],vals[i]);
                byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(seed*29+i*17+(i>>2));
                ram[0xa1]=0x65;ram[0xa2]=(byte)0xdf;e.writeMemory(a("INTMEM",0),ram);
                byte[] sfr=new byte[256];for(int i=0;i<256;i++)sfr[i]=(byte)(seed^i^0x5a);e.writeMemory(a("SFR",0),sfr);
                byte[] xdata=new byte[65536];for(int i=0;i<xdata.length;i++)xdata[i]=(byte)(seed+i*3+(i>>8));e.writeMemory(a("EXTMEM",0),xdata);
                e.writeRegister(e.getPCRegister(),t);
                for(int i=0;i<256&&!e.getExecutionAddress().equals(a("CODE",0xdf65));i++){
                    if(!e.step(monitor))throw new Exception(String.format("leaf %04X seed=%02X bank=%d dps=%d at %s: %s",t,seed,bank,dps,e.getExecutionAddress(),e.getLastError()));
                    steps++;
                }
                need(e.getExecutionAddress().equals(a("CODE",0xdf65)),"return mismatch "+Integer.toHexString(t));
                for(int i=0;i<names.length;i++){
                    String[] v=f[4+i].split("/");int expected=Integer.parseInt(v[0],16),mask=v.length==1?(names[i].startsWith("DPTR")||names[i].equals("JM_DPTR1")?65535:255):Integer.parseInt(v[1],16);
                    int got=reg(e,names[i]);
                    need((got&mask)==expected,String.format("register mismatch %04X %s seed=%02X bank=%d dps=%d got=%04X expected=%04X/%04X",t,names[i],seed,bank,dps,got,expected,mask));
                }
                byte[] rv=HexFormat.of().parseHex(f[11]),rm=HexFormat.of().parseHex(f[12]);need(rv.length==256&&rm.length==256,"RAM masks");
                for(int i=0;i<256;i++){
                    int got=e.readMemoryByte(a("INTMEM",i))&255;
                    need((got&(rm[i]&255))==(rv[i]&255),String.format("RAM mismatch %04X at %02X",t,i));
                }
                cases++;targets.add(t);
            }
        }finally{e.dispose();}
        need(cases==n(h[2]),"case count");
        println("LEAF_REPLAY_PASS cases="+cases+" targets="+targets.size()+" checks="+checks+" steps="+steps);
    }
}
