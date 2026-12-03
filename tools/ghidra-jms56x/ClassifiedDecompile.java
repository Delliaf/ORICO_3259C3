// Classified logical-view decompiler. Original-derived output is owner-local only.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class ClassifiedDecompile extends GhidraScript {
    static final Map<String,String> HASHES=Map.of(
        "w1b0","1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac",
        "w1b1","dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac",
        "w2","2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54");
    static final Map<String,Integer> SIZES=Map.of("w1b0",44540,"w1b1",10236,"w2",0xdf65);
    static final Map<String,Integer> COUNTS=Map.of("w1b0",20911,"w1b1",4270,"w2",29363);
    static final String SYNTHETIC="fd382594358c9814ff9f42e5ded2d338efc197b8f87ed0096c7f9ffffab89f99";
    record Span(int length,String kind){}
    void need(boolean yes,String reason)throws Exception{if(!yes)throw new Exception(reason);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    String vn(Varnode v){return v==null?"-":v.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(v.getOffset(),16)+":"+v.getSize();}
    String clean(String s){return s==null?"":s.replaceAll("[\\r\\n\\t]+"," ");}
    public void run()throws Exception{
        need(isRunningHeadless(),"fresh headless project required");
        String[] args=getScriptArgs();need(args.length==3,"plan hash output");
        byte[] raw=Files.readAllBytes(Path.of(args[0]));need(sha(raw).equals(args[1]),"plan identity");
        List<String> rows=Files.readAllLines(Path.of(args[0]));String[] h=rows.get(0).split("\\t",-1);
        need(h.length==5&&h[0].equals("H")&&HASHES.containsKey(h[1]),"plan header");
        String view=h[1];int size=Integer.parseInt(h[2]);boolean synthetic=h[4].equals("synthetic");
        need(synthetic?(size==128&&h[3].equals(SYNTHETIC)):(h[4].equals("original")&&size==SIZES.get(view)&&h[3].equals(HASHES.get(view))),"view identity");
        String profile="8051:BE:16:JMS56x-"+(view.equals("w2")?"W2":"W1")+"-alu-experimental";
        need(currentProgram.getLanguageID().toString().equals(profile),"profile mismatch");
        byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a(0),code)==size&&sha(code).equals(h[3]),"CODE identity");
        need(currentProgram.getFunctionManager().getFunctionCount()==0,"fresh project required");
        TreeMap<Integer,Span> spans=new TreeMap<>();TreeMap<Integer,TreeSet<Integer>> bodies=new TreeMap<>();BitSet occupied=new BitSet(size);
        for(String row:rows.subList(1,rows.size())){
            String[] f=row.split("\\t",-1);need(f.length>=3,"row shape");int pc=Integer.parseInt(f[1]);
            need(pc>=0&&pc<size,"address bounds");
            if(f[0].equals("I")){
                need(f.length==4&&Set.of("candidate-code","orphan-code","isolated-ret").contains(f[3]),"instruction classification");
                int n=Integer.parseInt(f[2]);need(n>=1&&n<=3&&pc+n<=size&&occupied.get(pc,pc+n).isEmpty(),"instruction span");
                occupied.set(pc,pc+n);need(spans.put(pc,new Span(n,f[3]))==null,"duplicate instruction");
            }else if(f[0].equals("F")){
                need(f.length==3&&!bodies.containsKey(pc),"duplicate function");TreeSet<Integer> b=new TreeSet<>();
                for(String s:f[2].split(","))need(b.add(Integer.parseInt(s)),"duplicate membership");
                need(b.contains(pc)&&b.size()<=4096,"body entry or size");bodies.put(pc,b);
            }else throw new Exception("unknown row");
        }
        need(spans.size()==(synthetic?16:COUNTS.get(view)),"classified count");
        for(var b:bodies.values())need(spans.keySet().containsAll(b),"unclassified membership");
        Path out=Path.of(args[2]);Files.createDirectory(out);Path cdir=Files.createDirectory(out.resolve("c"));
        int pcount=0,ecount=0,completed=0,failed=0;
        try(BufferedWriter p=Files.newBufferedWriter(out.resolve("pcode.tsv"));BufferedWriter e=Files.newBufferedWriter(out.resolve("raw-edges.tsv"))){
            p.write("H\t"+h[3]+"\t"+size+"\n");
            for(AddressSpace sp:currentProgram.getAddressFactory().getAllAddressSpaces())p.write("S\t"+Integer.toUnsignedString(sp.getSpaceID())+"\t"+sp.getName()+"\n");
            for(String n:new String[]{"ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL"}){
                var r=currentProgram.getRegister(n);if(r!=null)p.write("R\t"+n+"\t"+r.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(r.getAddress().getOffset(),16)+":"+r.getMinimumByteSize()+"\n");
            }
            for(var entry:spans.entrySet()){
                monitor.checkCancelled();int pc=entry.getKey(),n=entry.getValue().length();
                Instruction i=getInstructionAt(a(pc));
                if(i==null){DisassembleCommand cmd=new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false);need(cmd.applyTo(currentProgram,monitor),"decode "+pc);i=getInstructionAt(a(pc));}
                need(i!=null&&i.getLength()==n&&Arrays.equals(i.getBytes(),Arrays.copyOfRange(code,pc,pc+n)),"instruction mismatch "+pc);
                need(i.getFlowOverride()==FlowOverride.NONE,"flow override");
                p.write("I\t"+pc+"\t"+n+"\t"+entry.getValue().kind()+"\n");
                PcodeOp[] ops=i.getPcode();pcount+=ops.length;
                for(int k=0;k<ops.length;k++){
                    PcodeOp op=ops[k];p.write("P\t"+pc+"\t"+k+"\t"+op.getMnemonic()+"\t"+vn(op.getOutput()));
                    for(Varnode v:op.getInputs())p.write("\t"+vn(v));p.write("\n");
                }
                for(Address t:i.getFlows()){
                    need(t.getAddressSpace().equals(a(0).getAddressSpace()),"unexpected flow space");
                    e.write(pc+"\t"+t.getOffset()+"\t"+(i.getFlowType().isCall()?"call":"branch")+"\n");ecount++;
                }
                Address ft=i.getFallThrough();
                if(ft!=null){e.write(pc+"\t"+ft.getOffset()+"\t"+(i.getFlowType().isCall()?"barrier":"fall")+"\n");ecount++;}
                if(i.getFlowType().isComputed()&&(code[pc]&255)==0x73)p.write("X\t"+pc+"\tcomputed\n");
            }
        }
        DecompInterface dec=new DecompInterface();
        try(BufferedWriter m=Files.newBufferedWriter(out.resolve("functions.tsv"))){
            m.write("entry\tinstructions\tstatus\tc_chars\tdiagnostic\n");
            need(dec.openProgram(currentProgram),"decompiler open");
            for(var entry:bodies.entrySet()){
                monitor.checkCancelled();int pc=entry.getKey();TreeSet<Integer> members=entry.getValue();AddressSet body=new AddressSet();int returns=0;
                for(int q:members){
                    Instruction i=getInstructionAt(a(q));need(i!=null&&!i.getFlowType().isComputed()&&i.getFlowOverride()==FlowOverride.NONE,"unsupported body");
                    if(i.getFlowType().isTerminal()){need((code[q]&255)==0x22,"nonordinary exit");returns++;}
                    if(i.getFallThrough()!=null)need(members.contains((int)i.getFallThrough().getOffset()),"fall outside region");
                    if(!i.getFlowType().isCall())for(Address t:i.getFlows())need(members.contains((int)t.getOffset()),"branch outside region");
                    body.addRange(a(q),a(q+spans.get(q).length()-1));
                }
                need(returns>0&&currentProgram.getFunctionManager().getFunctionCount()==0,"fresh entry-scoped body");
                String name=String.format("candidate_%04x",pc);
                Function f=currentProgram.getFunctionManager().createFunction(name,a(pc),body,SourceType.USER_DEFINED);
                need(f!=null,"create entry-scoped function");
                try{
                    DecompileResults d=dec.decompileFunction(f,30,monitor);String c=d.decompileCompleted()&&d.getDecompiledFunction()!=null?d.getDecompiledFunction().getC():"";
                    boolean ok=!c.isBlank();if(ok){Files.writeString(cdir.resolve(String.format("%04X.c",pc)),c);completed++;}else failed++;
                    m.write(pc+"\t"+members.size()+"\t"+(ok?"completed":"failed")+"\t"+(ok?c.length():0)+"\t"+clean(d.getErrorMessage())+"\n");
                }finally{
                    need(currentProgram.getFunctionManager().removeFunction(a(pc)),"temporary function cleanup");
                    need(currentProgram.getFunctionManager().getFunctionCount()==0,"function leaked");
                    dec.flushCache();
                }
            }
        }finally{dec.dispose();}
        byte[] after=new byte[size];need(currentProgram.getMemory().getBytes(a(0),after)==size&&Arrays.equals(code,after),"CODE changed");
        println("CLASSIFIED_DECOMPILE_PASS view="+view+" instructions="+spans.size()+" pcode_ops="+pcount+" edges="+ecount+" completed="+completed+" failed="+failed+" code_unchanged=true");
    }
}
