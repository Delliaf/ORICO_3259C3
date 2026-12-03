// Qualified W07 model evidence comments only; no prototypes, disassembly or code changes.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class W2EvidenceAnnotate extends GhidraScript {
    static final String CODE="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54";
    static final String PLAN="75474b29eadc969e1524060d53506a8272c7e6a263a3367a134974c5bf839437";
    static final String MARK="[W07:W2_EVIDENCE]";
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    String merge(String old,String note)throws Exception{
        if(old==null||old.isEmpty())return note;
        int p=old.indexOf(MARK);
        if(p<0)return old+"\n"+note;
        int end=p+note.length();
        need(p==old.lastIndexOf(MARK)&&(p==0||old.charAt(p-1)=='\n')&&old.startsWith(note,p)&&(end==old.length()||(end<old.length()&&old.charAt(end)=='\n')),"conflicting previous W07 evidence comment");
        return old;
    }
    public void run()throws Exception{
        need(isRunningHeadless(),"headless isolated project required");
        String[] args=getScriptArgs();need(args.length==1,"annotation TSV required");
        byte[] plan=Files.readAllBytes(Path.of(args[0]));need(sha(plan).equals(PLAN),"qualified plan identity");
        String[] rows=new String(plan,StandardCharsets.UTF_8).split("\n");
        need(rows.length==24&&rows[0].equals("entry\tscope\tevidence\tcomment"),"annotation header/count");
        // GhidraScript.executeNormal opens an outer transaction. A nested rollback
        // does not independently restore the listing. We have made no edits yet.
        end(true);
        need(currentProgram.getCurrentTransactionInfo()==null,"outer transaction remains");
        int tx=currentProgram.startTransaction("W07 conditional W2 evidence comments");boolean commit=false;int changed=0;
        try{
            need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"W2 ALU profile required");
            byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a(0),code)==code.length&&sha(code).equals(CODE),"original W2 identity");
            int functions=currentProgram.getFunctionManager().getFunctionCount();
            TreeMap<Integer,String> previous=new TreeMap<>(),next=new TreeMap<>();
            for(int i=1;i<rows.length;i++){
                monitor.checkCancelled();
                String[] f=rows[i].split("\t",-1);need(f.length==4&&f[0].matches("[0-9A-F]{4}")&&f[1].equals("MODEL_ONLY")&&!f[2].isBlank()&&!f[3].isBlank(),"annotation row");
                int pc=Integer.parseInt(f[0],16);need(pc<code.length&&!next.containsKey(pc),"address bounds/duplicate");
                Address at=a(pc);var ins=currentProgram.getListing().getInstructionContaining(at);
                need(ins==null||ins.getAddress().equals(at),"existing instruction interior");
                String note=MARK+" Conditional model evidence only; not a physical ABI or proven runtime reachability.\n"+f[3]+"\nEvidence: "+f[2];
                String old=currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,at);
                previous.put(pc,old);next.put(pc,merge(old,note));
            }
            need(next.size()==23,"annotation inventory");
            for(var e:next.entrySet()){
                monitor.checkCancelled();Address at=a(e.getKey());
                String old=currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,at);
                need(Objects.equals(old,previous.get(e.getKey())),"comment changed since preflight");
                if(!Objects.equals(old,e.getValue())){currentProgram.getListing().setComment(at,CodeUnit.PRE_COMMENT,e.getValue());changed++;}
                need(Objects.equals(currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,at),e.getValue()),"annotation readback");
            }
            byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after)&&functions==currentProgram.getFunctionManager().getFunctionCount(),"CODE/function mutation");
            monitor.checkCancelled();commit=true;
        }finally{
            currentProgram.endTransaction(tx,commit);
            need(currentProgram.getCurrentTransactionInfo()==null,"annotation transaction remains");
        }
        println("W2_EVIDENCE_ANNOTATE_PASS entries=23 changed="+changed+" unchanged="+(23-changed)+" code_unchanged=true functions_unchanged=true");
    }
}
