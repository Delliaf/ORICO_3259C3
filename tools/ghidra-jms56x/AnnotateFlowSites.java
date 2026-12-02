// Conditional comments only. No new references, symbols, instructions outside
// the provided candidate sites, or firmware byte modifications.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class AnnotateFlowSites extends GhidraScript {
    Address a(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"dynamic ALU profile required");
        String[] args=getScriptArgs();need(args.length==2,"annotation file and expected SHA256 required");
        Path path=Path.of(args[0]);byte[] plan=Files.readAllBytes(path);
        need(sha(plan).equals(args[1]),"annotation file hash mismatch");
        List<String> rows=Files.readAllLines(path);
        String[] h=rows.get(0).split("\t");
        byte[] code=new byte[0xdf65];
        need(currentProgram.getMemory().getBytes(a(0),code)==code.length,"CODE read");
        need(h.length==3&&h[0].equals("H")&&h[1].equals(sha(code))&&h[1].equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54")&&h[2].matches("[0-9a-f]{64}"),"identity");
        int mem=0,calls=0;Set<Integer> seen=new HashSet<>();
        for(String line:rows.subList(1,rows.size())){
            monitor.checkCancelled();String[] f=line.split("\t",-1);
            need(f.length==4,"row shape");int p=Integer.parseInt(f[1]);need(p>=0&&p<code.length&&seen.add(p),"site bound/duplicate");
            Instruction i=getInstructionAt(a(p));
            if(i==null){
                DisassembleCommand cmd=new DisassembleCommand(a(p),new AddressSet(a(p),a(Math.min(code.length-1,p+2))),false);
                need(cmd.applyTo(currentProgram,monitor),"disassembly failure");
                i=getInstructionAt(a(p));
            }
            need(i!=null,"missing instruction");
            String comment;
            if(f[0].equals("M")){
                int addr=Integer.parseInt(f[3]);
                need(addr>=0&&addr<=65535&&i.getLength()==1&&i.getMnemonicString().equals("MOVX"),"memory annotation mismatch");
                need((f[2].equals("LOAD")&&(code[p]&255)==0xe0)||(f[2].equals("STORE")&&(code[p]&255)==0xf0),"operation mismatch");
                comment=String.format("[W07 conditional flow] XDATA %s at 0x%04X in all observed candidate contexts; DPS 0/1 assumption, no physical MMIO proof.",f[2],addr);mem++;
            }else if(f[0].equals("C")){
                int target=Integer.parseInt(f[2]);need(Set.of(0x59f7,0x5a10,0xab00,0xab1c).contains(target),"unknown helper");
                need(i.getFlowType().isCall()&&Arrays.asList(i.getFlows()).contains(a(target)),"call target mismatch");
                need(f[3].matches("([A-Z0-9]+=[0-9A-F]{2,4})(,[A-Z0-9]+=[0-9A-F]{2,4})*"),"argument encoding");
                comment=String.format("[W07 conditional flow] pre-call 0x%04X, DPS=0 contexts: %s. Not a callee-state or ABI proof.",target,f[3]);calls++;
            }else throw new Exception("unknown annotation kind");
            String old=currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,a(p));
            if(old==null||old.isEmpty())currentProgram.getListing().setComment(a(p),CodeUnit.PRE_COMMENT,comment);
            else if(!old.contains(comment))currentProgram.getListing().setComment(a(p),CodeUnit.PRE_COMMENT,old+"\n"+comment);
            need(currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,a(p)).contains(comment),"annotation not stored");
        }
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
        println("FLOW_ANNOTATE_PASS memory="+mem+" calls="+calls+" code_unchanged=true");
    }
}
