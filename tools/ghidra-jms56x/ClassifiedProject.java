// Read-only original classification -> persistent Ghidra analysis project.
// Primary function bodies never overlap; additional entries remain explicit labels.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.util.*;
import java.nio.file.*;
import java.security.*;

public class ClassifiedProject extends GhidraScript {
    static final Map<String,String> HASHES=Map.of(
        "w1b0","1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac",
        "w1b1","dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac",
        "w2","2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54");
    static final Map<String,String> PLANS=Map.of(
        "w1b0","880c3e2045443c8d94537a5c66b1f83a0c5c0d26d08272470709f1af696e6a77",
        "w1b1","72cbcf0954ccd3b82be22913fae18349d11d907fc4233a977b42dea9a6bfadfd",
        "w2","03cc186714d914af774cca112be97227bf72d895a4d742ffbd09bfb8d2c028be");
    static final Map<String,Integer> SIZES=Map.of("w1b0",44540,"w1b1",10236,"w2",0xdf65);
    static final Map<String,Integer> COUNTS=Map.of("w1b0",20911,"w1b1",4270,"w2",29363);
    static final Map<String,Integer> ENTRIES=Map.of("w1b0",618,"w1b1",127,"w2",445);
    void need(boolean yes,String reason)throws Exception{if(!yes)throw new Exception(reason);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    String name(int pc,boolean primary){return String.format(primary?"candidate_%04x":"shared_entry_%04x",pc);}
    String comment(int pc,boolean primary,int members){return "[W07:CLASSIFIED_PROJECT] "+(primary?"Primary nonoverlapping structural candidate":"Overlapping structural entry; use entry-scoped exported C for full body")+"; "+members+" instructions; ABI and runtime reachability not established.";}
    AddressSet body(Set<Integer> members,Map<Integer,Integer> spans){AddressSet b=new AddressSet();for(int pc:members)b.addRange(a(pc),a(pc+spans.get(pc)-1));return b;}
    public void run()throws Exception{
        need(isRunningHeadless(),"headless required");String[] args=getScriptArgs();
        need(args.length==2&&(args[0].equals("build")||args[0].equals("check")),"build/check plan");
        boolean build=args[0].equals("build");
        byte[] raw=Files.readAllBytes(Path.of(args[1]));List<String> rows=Files.readAllLines(Path.of(args[1]));
        String[] h=rows.get(0).split("\\t",-1);need(h.length==5&&h[0].equals("H")&&h[4].equals("original")&&HASHES.containsKey(h[1]),"original header");
        String v=h[1];int size=Integer.parseInt(h[2]);need(size==SIZES.get(v)&&h[3].equals(HASHES.get(v))&&sha(raw).equals(PLANS.get(v)),"exact original plan");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-"+(v.equals("w2")?"W2":"W1")+"-alu-experimental"),"profile");
        byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a(0),code)==size&&sha(code).equals(HASHES.get(v)),"CODE identity");
        TreeMap<Integer,Integer> spans=new TreeMap<>();TreeMap<Integer,TreeSet<Integer>> bodies=new TreeMap<>();BitSet occupied=new BitSet(size);
        for(String row:rows.subList(1,rows.size())){
            String[] f=row.split("\\t",-1);need(f.length>=3,"row shape");int pc=Integer.parseInt(f[1]);need(0<=pc&&pc<size,"address");
            if(f[0].equals("I")){
                need(f.length==4&&Set.of("candidate-code","orphan-code","isolated-ret").contains(f[3]),"classification");
                int n=Integer.parseInt(f[2]);need(n>=1&&n<=3&&pc+n<=size&&occupied.get(pc,pc+n).isEmpty(),"span");
                occupied.set(pc,pc+n);need(spans.put(pc,n)==null,"duplicate instruction");
            }else if(f[0].equals("F")){
                need(f.length==3&&!bodies.containsKey(pc),"duplicate entry");TreeSet<Integer> b=new TreeSet<>();
                for(String s:f[2].split(","))need(b.add(Integer.parseInt(s)),"duplicate membership");
                need(b.contains(pc),"entry absent");bodies.put(pc,b);
            }else throw new Exception("unknown row");
        }
        need(spans.size()==COUNTS.get(v)&&bodies.size()==ENTRIES.get(v),"inventory");
        for(var b:bodies.values())need(spans.keySet().containsAll(b),"unclassified membership");
        List<Integer> order=new ArrayList<>(bodies.keySet());order.sort(Comparator.<Integer>comparingInt(p->-bodies.get(p).size()).thenComparingInt(p->p));
        Set<Integer> primary=new TreeSet<>(),owned=new TreeSet<>(),union=new TreeSet<>();
        for(int p:order){var b=bodies.get(p);union.addAll(b);if(Collections.disjoint(owned,b)){owned.addAll(b);primary.add(p);}}
        if(build){
            need(currentProgram.getFunctionManager().getFunctionCount()==0,"fresh project required");
            end(true);need(currentProgram.getCurrentTransactionInfo()==null,"outer transaction remains");
            int tx=currentProgram.startTransaction("W07 classified project");boolean commit=false;
            try{
                for(var entry:spans.entrySet()){
                    monitor.checkCancelled();int pc=entry.getKey(),n=entry.getValue();
                    if(getInstructionAt(a(pc))==null){
                        DisassembleCommand cmd=new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false);
                        need(cmd.applyTo(currentProgram,monitor),"decode");
                    }
                    verifyInstruction(pc,n,code);
                }
                for(int p:primary){
                    monitor.checkCancelled();Function f=currentProgram.getFunctionManager().createFunction(name(p,true),a(p),body(bodies.get(p),spans),SourceType.USER_DEFINED);
                    need(f!=null,"primary function creation");
                }
                for(int p:bodies.keySet()){
                    monitor.checkCancelled();boolean selected=primary.contains(p);
                    if(!selected)need(createLabel(a(p),name(p,false),true,SourceType.USER_DEFINED)!=null,"shared label");
                    currentProgram.getListing().setComment(a(p),CodeUnit.PRE_COMMENT,comment(p,selected,bodies.get(p).size()));
                }
                verify(spans,bodies,primary,code);
                monitor.checkCancelled();commit=true;
            }finally{currentProgram.endTransaction(tx,commit);}
            need(currentProgram.getCurrentTransactionInfo()==null,"transaction remains");
        }else verify(spans,bodies,primary,code);
        println("CLASSIFIED_PROJECT_PASS mode="+args[0]+" view="+v+" instructions="+spans.size()+" entries="+bodies.size()+" primary="+primary.size()+" shared_labels="+(bodies.size()-primary.size())+" primary_instructions="+owned.size()+" all_candidate_instructions="+union.size()+" code_unchanged=true");
    }
    void verifyInstruction(int pc,int n,byte[] code)throws Exception{
        Instruction i=getInstructionAt(a(pc));
        need(i!=null&&i.getLength()==n&&Arrays.equals(i.getBytes(),Arrays.copyOfRange(code,pc,pc+n))&&i.getFlowOverride()==FlowOverride.NONE,"instruction identity");
    }
    void verify(Map<Integer,Integer> spans,Map<Integer,TreeSet<Integer>> bodies,Set<Integer> primary,byte[] code)throws Exception{
        int count=0;var it=currentProgram.getListing().getInstructions(true);
        while(it.hasNext()){monitor.checkCancelled();Instruction i=it.next();int p=(int)i.getAddress().getOffset();need(spans.containsKey(p),"extra instruction");verifyInstruction(p,spans.get(p),code);count++;}
        need(count==spans.size(),"instruction inventory");
        need(currentProgram.getFunctionManager().getFunctionCount()==primary.size(),"function inventory");
        for(int p:bodies.keySet()){
            boolean selected=primary.contains(p);Function f=currentProgram.getFunctionManager().getFunctionAt(a(p));
            if(selected)need(f!=null&&f.getName().equals(name(p,true))&&f.getBody().hasSameAddresses(body(bodies.get(p),spans)),"primary body");
            else need(f==null&&Arrays.stream(currentProgram.getSymbolTable().getSymbols(a(p))).anyMatch(s->s.getName().equals(name(p,false))),"shared label identity");
            String old=currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,a(p));
            need(old!=null&&old.contains(comment(p,selected,bodies.get(p).size())),"entry note");
        }
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
    }
}
