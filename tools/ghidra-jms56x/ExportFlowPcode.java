// Recursive candidate CFG extraction from exact original W2, without auto-analysis.
// All generated instructions/P-code stay in the private lab.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class ExportFlowPcode extends GhidraScript {
    Address a(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String vn(Varnode v){return v==null?"-":v.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(v.getOffset(),16)+":"+v.getSize();}
    boolean valid(int p,int size,BitSet data){return p>=0&&p<size&&!data.get(p);}
    void runRoot(int p,TreeSet<Integer> todo,int size,BitSet data){if(valid(p,size,data))todo.add(p);}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"dynamic ALU profile required");
        String[] args=getScriptArgs();boolean fixture=args.length==2&&args[1].equals("fixture");
        int size=fixture? (int)currentProgram.getMemory().getBlock(a(0)).getSize():0xdf65;
        byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a(0),code)==size,"CODE read");
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code));
        if(!fixture)need(digest.equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline mismatch");
        BitSet data=new BitSet(size);
        Map<Integer,List<Integer>> special=new TreeMap<>();
        TreeSet<Integer> roots=new TreeSet<>();
        if(fixture)roots.add(0);
        else{
            List<String> rows=Files.readAllLines(Path.of(args[1]));
            String[] h=rows.get(0).split("\t");need(h[0].equals("H")&&h[1].equals(digest)&&Integer.parseInt(h[2])==size,"plan identity");
            for(String line:rows.subList(1,rows.size())){
                String[] f=line.split("\t",-1);int p=Integer.parseInt(f[1]);
                if(f[0].equals("C")||f[0].equals("S")){
                    int start=Integer.parseInt(f[2]),end=Integer.parseInt(f[3]);
                    need(start>=0&&start<end&&end<=size&&(data.nextSetBit(start)<0||data.nextSetBit(start)>=end),"data extent");
                    data.set(start,end);List<Integer> targets=new ArrayList<>();
                    if(f[0].equals("C"))targets.add(end);
                    else {targets.add(Integer.parseInt(f[6]));for(String t:f[7].split(","))targets.add(Integer.parseInt(t.split(":")[1]));}
                    special.put(p,targets);
                }else if(f[0].equals("D")){
                    // Candidate callbacks are possible entries, not resolved flow.
                    for(String t:f[5].split(","))runRoot(Integer.parseInt(t),roots,size,data);
                }
            }
            for(int p:new int[]{0,3,0x13,0x3b,0x43,0xcf3e,0x59f7,0x5a10,0xab00,0xab1c,0xa22a,0xd954,0xdede,0xd6ef,0xd8b3,0xdcd9,0xdce4,0xdcef})if(valid(p,size,data))roots.add(p);
        }
        Path out=Path.of(args[0]);Files.createDirectory(out);
        TreeSet<Integer> todo=new TreeSet<>(roots),seen=new TreeSet<>();
        BitSet occupied=new BitSet(size);int conflicts=0,edges=0,ops=0,unresolved=0;
        try(BufferedWriter w=Files.newBufferedWriter(out.resolve("pcode.tsv"))){
            w.write("H\t"+digest+"\t"+size+"\n");
            for(AddressSpace sp:currentProgram.getAddressFactory().getAllAddressSpaces())w.write("S\t"+Integer.toUnsignedString(sp.getSpaceID())+"\t"+sp.getName()+"\n");
            for(String r:new String[]{"ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL"}){
                var reg=currentProgram.getRegister(r);need(reg!=null,"missing "+r);w.write("R\t"+r+"\t"+reg.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(reg.getAddress().getOffset(),16)+":"+reg.getMinimumByteSize()+"\n");
            }
            for(int p:roots)w.write("T\t"+p+"\n");
            while(!todo.isEmpty()){
                monitor.checkCancelled();int p=todo.pollFirst();if(!seen.add(p))continue;
                if(!valid(p,size,data)||occupied.get(p)){conflicts++;w.write("X\t"+p+"\tconflict\n");continue;}
                DisassembleCommand cmd=new DisassembleCommand(a(p),new AddressSet(a(p),a(Math.min(size-1,p+2))),false);
                if(!cmd.applyTo(currentProgram,monitor)){unresolved++;w.write("X\t"+p+"\tdisassemble\n");continue;}
                Instruction i=getInstructionAt(a(p));
                if(i==null||p+i.getLength()>size||data.nextSetBit(p)>=0&&data.nextSetBit(p)<p+i.getLength()||occupied.nextSetBit(p)>=0&&occupied.nextSetBit(p)<p+i.getLength()){
                    conflicts++;w.write("X\t"+p+"\tspan\n");continue;
                }
                occupied.set(p,p+i.getLength());PcodeOp[] pc=i.getPcode();ops+=pc.length;
                w.write("I\t"+p+"\t"+i.getLength()+"\t"+i.getFlowType()+"\n");
                for(int k=0;k<pc.length;k++){
                    PcodeOp op=pc[k];w.write("P\t"+p+"\t"+k+"\t"+op.getMnemonic()+"\t"+vn(op.getOutput()));
                    for(Varnode v:op.getInputs())w.write("\t"+vn(v));w.write("\n");
                }
                List<Integer> sp=special.get(p);
                if(sp!=null){
                    for(int t:sp){w.write("E\t"+p+"\t"+t+"\tbarrier\n");edges++;runRoot(t,todo,size,data);}
                    for(Address t:i.getFlows())if(t.getAddressSpace().equals(a(0).getAddressSpace())){
                        int q=(int)t.getOffset();w.write("E\t"+p+"\t"+q+"\tbarrier\n");edges++;runRoot(q,todo,size,data);
                    }
                }else{
                    for(Address t:i.getFlows())if(t.getAddressSpace().equals(a(0).getAddressSpace())){
                        int q=(int)t.getOffset();w.write("E\t"+p+"\t"+q+"\t"+(i.getFlowType().isCall()?"call":"branch")+"\n");edges++;runRoot(q,todo,size,data);
                    }
                    Address f=i.getFallThrough();
                    if(f!=null){int q=(int)f.getOffset();w.write("E\t"+p+"\t"+q+"\t"+(i.getFlowType().isCall()?"barrier":"fall")+"\n");edges++;runRoot(q,todo,size,data);}
                    if(i.getFlowType().isComputed()){unresolved++;w.write("X\t"+p+"\tcomputed\n");}
                }
            }
        }
        println("FLOW_PCODE_EXPORT_PASS visited="+seen.size()+" bytes="+occupied.cardinality()+" ops="+ops+" edges="+edges+" conflicts="+conflicts+" unresolved="+unresolved);
    }
}
