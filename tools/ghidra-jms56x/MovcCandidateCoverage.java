// Recover two explicitly bounded W2 candidate regions; do not promote them to reached roots.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class MovcCandidateCoverage extends GhidraScript {
    static final String CODE_SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54";
    static final String GRAPH_SHA="cf9ba0ee531811ac3da975aa957f6ca482274682f1792e01ac57f5d5fdb31c2c";
    static final int SIZE=0xdf65;
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    byte[] code()throws Exception{byte[] b=new byte[SIZE];need(currentProgram.getMemory().getBytes(a(0),b)==SIZE,"CODE read");return b;}
    int region(int p){if(p>=0x5ab9&&p<0x5ae6)return 0;if(p>=0xc96a&&p<0xc98e)return 1;return -1;}
    String hx(int p){return String.format("%04X",p);}
    public void run()throws Exception{
        String[] args=getScriptArgs();need(args.length==2,"prior graph TSV and new output TSV");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        byte[] b=code();need(sha(b).equals(CODE_SHA),"baseline identity");
        Path prior=Path.of(args[0]);need(sha(Files.readAllBytes(prior)).equals(GRAPH_SHA),"prior graph identity");
        BitSet old=new BitSet(SIZE),occupied=new BitSet(SIZE);
        int oldCount=0;
        try(BufferedReader r=Files.newBufferedReader(prior)){
            for(String s;(s=r.readLine())!=null;)if(s.startsWith("I\t")){
                String[] f=s.split("\t");int p=Integer.parseInt(f[1]),n=Integer.parseInt(f[2]);
                old.set(p,p+n);oldCount++;
            }
        }
        need(oldCount==25590,"old instruction count");
        TreeSet<Integer> todo=new TreeSet<>(Arrays.asList(0x5ab9,0xc96a)),seen=new TreeSet<>(),loads=new TreeSet<>();
        int count=0,bytes=0,ops=0,edges=0,external=0,computed=0,returns=0;
        int codeSpace=a(0).getAddressSpace().getSpaceID();
        try(BufferedWriter w=Files.newBufferedWriter(Path.of(args[1]),StandardOpenOption.CREATE_NEW)){
            w.write("scope\tbounded_candidate_only\nT\t5AB9\nT\tC96A\n");
            while(!todo.isEmpty()){
                monitor.checkCancelled();int p=todo.pollFirst();if(!seen.add(p))continue;
                int reg=region(p);need(reg>=0&&!old.get(p)&&!occupied.get(p),"entry overlap "+hx(p));
                int end=reg==0?0x5ae6:0xc98e;
                need(new DisassembleCommand(a(p),new AddressSet(a(p),a(Math.min(end-1,p+2))),false).applyTo(currentProgram,monitor),"disassemble "+hx(p));
                Instruction i=getInstructionAt(a(p));need(i!=null,"missing "+hx(p));
                int n=i.getLength();need(p+n<=end&&old.get(p,p+n).isEmpty()&&occupied.get(p,p+n).isEmpty(),"span overlap "+hx(p));
                occupied.set(p,p+n);count++;bytes+=n;PcodeOp[] pc=i.getPcode();ops+=pc.length;
                int reads=0;
                for(PcodeOp op:pc)if(op.getOpcode()==PcodeOp.LOAD&&op.getInput(0).isConstant()&&op.getInput(0).getOffset()==Integer.toUnsignedLong(codeSpace))reads++;
                if(reads>0){need((b[p]&255)==0x93||(b[p]&255)==0x83,"unexpected CODE read");loads.add(p);}
                if((b[p]&255)==0x93||(b[p]&255)==0x83)need(reads>0,"MOVC without CODE load");
                w.write("I\t"+hx(p)+"\t"+n+"\t"+i.getFlowType()+"\t"+pc.length+"\t"+reads+"\n");
                TreeMap<Integer,String> targets=new TreeMap<>();
                for(Address t:i.getFlows())if(t.getAddressSpace().equals(a(0).getAddressSpace()))targets.put((int)t.getOffset(),i.getFlowType().isCall()?"call":"branch");
                Address ft=i.getFallThrough();if(ft!=null)targets.put((int)ft.getOffset(),"fall");
                for(var entry:targets.entrySet()){
                    int t=entry.getKey();boolean local=region(t)==reg;
                    if(local)todo.add(t);else external++;
                    edges++;w.write("E\t"+hx(p)+"\t"+hx(t)+"\t"+entry.getValue()+"\t"+(local?"local":"external_unexpanded")+"\n");
                }
                if(i.getFlowType().isComputed()){computed++;w.write("X\t"+hx(p)+"\tcomputed_unresolved\n");}
                if(i.getFlowType().isTerminal()&&!i.getFlowType().isComputed()){returns++;w.write("X\t"+hx(p)+"\tterminal\n");}
            }
        }
        need(loads.equals(new TreeSet<>(Arrays.asList(0x5abf,0x5ac4,0x5ac9,0x5acd,0x5ad6,0x5adc,0xc979,0xc981))),"missing or extra MOVC");
        need(sha(code()).equals(CODE_SHA),"CODE changed");
        println("MOVC_CANDIDATE_COVERAGE_PASS instructions="+count+" bytes="+bytes+" ops="+ops+" edges="+edges+" external="+external+" computed="+computed+" terminals="+returns+" movc="+loads.size()+" reachable_proven=false");
    }
}
