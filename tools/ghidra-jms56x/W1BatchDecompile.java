// W1 local batch decompilation of bounded, nonoverlapping candidate bodies.
// No inferred ABI promoted to verified. Preserve original bytes and report failures.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class W1BatchDecompile extends GhidraScript {
    record Body(int entry,String name,TreeMap<Integer,Integer> instructions){}
    record Label(int entry,String name,String provenance,String kind){}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    String clean(String s){return s==null?"":s.replaceAll("[\\r\\n\\t]+"," ");}
    void decode(int pc,int length)throws Exception{
        Instruction i=getInstructionAt(a(pc));
        if(i==null){
            DisassembleCommand cmd=new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+length-1)),false);
            need(cmd.applyTo(currentProgram,monitor),"decode "+pc);
            i=getInstructionAt(a(pc));
        }
        need(i!=null&&i.getLength()==length,"instruction mismatch "+pc);
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"W1 profile required");
        String[] args=getScriptArgs();need(args.length==3,"plan, expected SHA256, new output required");
        Path plan=Path.of(args[0]);need(sha(Files.readAllBytes(plan)).equals(args[1]),"plan identity");
        List<String> rows=Files.readAllLines(plan);String[] h=rows.get(0).split("\t");
        need(h.length==4&&h[0].equals("H")&&h[3].matches("[0-9a-f]{64}"),"header");
        int bank=Integer.parseInt(h[1]);need(bank==0||bank==1,"bank");
        int size=bank==0?44540:10236;byte[] code=new byte[size];
        need(currentProgram.getMemory().getBytes(a(0),code)==size,"CODE read");
        need(sha(code).equals(h[2])&&h[2].equals(bank==0?"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac":"dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac"),"baseline mismatch");
        TreeMap<Integer,Body> bodies=new TreeMap<>();TreeMap<Integer,Label> labels=new TreeMap<>();
        BitSet occupied=new BitSet(size);Set<String> names=new HashSet<>();
        for(String row:rows.subList(1,rows.size())){
            String[] f=row.split("\t",-1);int pc=Integer.parseInt(f[1]);
            need(pc>=0&&pc<size&&f[2].matches("[A-Za-z_][A-Za-z0-9_]*"),"entry/name");
            if(f[0].equals("L")){
                need(f.length==5&&Set.of("orphan-candidate","bounded-software").contains(f[4]),"label");
                need(labels.put(pc,new Label(pc,f[2],f[3],f[4]))==null,"duplicate label");
            }else if(f[0].equals("F")){
                need(f.length==4&&names.add(f[2]),"function name");
                TreeMap<Integer,Integer> ins=new TreeMap<>();
                for(String pair:f[3].split(",")){
                    String[] v=pair.split(":");int p=Integer.parseInt(v[0]),n=Integer.parseInt(v[1]);
                    need(p>=0&&n>=1&&n<=3&&p+n<=size&&(occupied.nextSetBit(p)<0||occupied.nextSetBit(p)>=p+n),"overlapping body");
                    occupied.set(p,p+n);ins.put(p,n);
                }
                need(ins.containsKey(pc)&&bodies.put(pc,new Body(pc,f[2],ins))==null,"function entry");
            }else throw new Exception("plan row");
        }
        Path out=Path.of(args[2]);Files.createDirectory(out);Path cdir=Files.createDirectory(out.resolve("c"));
        // Decode only listed instruction spans; do not auto-analyze data.
        for(Body b:bodies.values())for(var e:b.instructions.entrySet())decode(e.getKey(),e.getValue());
        for(Body b:bodies.values()){
            AddressSet body=new AddressSet();int returns=0;
            for(var e:b.instructions.entrySet()){
                int pc=e.getKey();Instruction i=getInstructionAt(a(pc));body.addRange(a(pc),a(pc+e.getValue()-1));
                need(!i.getFlowType().isComputed(),"computed body");
                if(i.getFlowType().isTerminal()){need((code[pc]&255)==0x22,"nonordinary terminal");returns++;}
                Address fall=i.getFallThrough();
                if(fall!=null)need(b.instructions.containsKey((int)fall.getOffset()),"fall outside body "+pc);
                for(Address t:i.getFlows())if(!i.getFlowType().isCall())need(b.instructions.containsKey((int)t.getOffset()),"branch outside body "+pc);
            }
            need(returns>0&&getFunctionAt(a(b.entry))==null,"return/fresh program");
            Function f=currentProgram.getFunctionManager().createFunction(b.name,a(b.entry),body,SourceType.USER_DEFINED);
            need(f!=null,"create function "+b.name);
            f.setComment("W07 candidate ordinary function; default Ghidra ABI unverified; physical bank and reachability unknown.");
        }
        for(Label l:labels.values()){
            Function f=getFunctionAt(a(l.entry));
            if(f==null){
                // Fragment labels can lie inside other functions. No function boundary implied.
                currentProgram.getSymbolTable().createLabel(a(l.entry),l.name,SourceType.USER_DEFINED);
            }else need(f.getName().equals(l.name),"named function mismatch");
            String comment="[W07 "+l.kind+"] "+l.name+"; evidence "+l.provenance+"; software observation, not physical ABI.";
            currentProgram.getListing().setComment(a(l.entry),CodeUnit.PRE_COMMENT,comment);
            need(currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,a(l.entry)).equals(comment),"label comment");
        }
        int completed=0,failed=0,edges=0,insCount=0,memRows=0;
        DecompInterface dec=new DecompInterface();
        try(BufferedWriter manifest=Files.newBufferedWriter(out.resolve("functions.tsv"));
            BufferedWriter calls=Files.newBufferedWriter(out.resolve("calls.tsv"));
            BufferedWriter memory=Files.newBufferedWriter(out.resolve("memory.tsv"))){
            manifest.write("entry\tname\tinstructions\tstatus\tc_chars\tdefault_abi_unverified\tdiagnostic\n");
            calls.write("entry\tcaller\ttarget\tpartitioned_target\n");
            memory.write("entry\tpc\toperation\tspace\twidth\n");
            need(dec.openProgram(currentProgram),"decompiler open");
            for(Body b:bodies.values()){
                monitor.checkCancelled();Function f=getFunctionAt(a(b.entry));insCount+=b.instructions.size();
                for(int pc:b.instructions.keySet()){
                    Instruction i=getInstructionAt(a(pc));
                    if(i.getFlowType().isCall())for(Address t:i.getFlows()){
                        calls.write(String.format("%04X\t%04X\t%04X\t%b\n",b.entry,pc,t.getOffset(),bodies.containsKey((int)t.getOffset())));edges++;
                    }
                    for(PcodeOp op:i.getPcode()){
                        if(op.getOpcode()!=PcodeOp.LOAD&&op.getOpcode()!=PcodeOp.STORE)continue;
                        need(op.getInput(0).isConstant(),"memory space ID");
                        AddressSpace sp=currentProgram.getAddressFactory().getAddressSpace((int)op.getInput(0).getOffset());
                        need(sp!=null,"memory space");
                        int width=op.getOpcode()==PcodeOp.LOAD?op.getOutput().getSize():op.getInput(2).getSize();
                        memory.write(String.format("%04X\t%04X\t%s\t%s\t%d\n",b.entry,pc,op.getMnemonic(),sp.getName(),width));memRows++;
                    }
                }
                DecompileResults d=dec.decompileFunction(f,15,monitor);
                if(d.decompileCompleted()&&d.getDecompiledFunction()!=null){
                    String c=d.getDecompiledFunction().getC();
                    need(!c.isBlank(),"empty C");
                    String prefix="/* W07 ANALYSIS ONLY. Default ABI unverified. Logical W1 view, not physical mapping. See memory.tsv for distinct address spaces. Not compilable replacement firmware. */\n";
                    Files.writeString(cdir.resolve(String.format("%04X_%s.c",b.entry,b.name)),prefix+c);
                    manifest.write(String.format("%04X\t%s\t%d\tcompleted\t%d\ttrue\t%s\n",b.entry,b.name,b.instructions.size(),c.length(),clean(d.getErrorMessage())));completed++;
                }else{
                    manifest.write(String.format("%04X\t%s\t%d\tfailed\t0\ttrue\t%s\n",b.entry,b.name,b.instructions.size(),clean(d.getErrorMessage())));failed++;
                }
            }
        }finally{dec.dispose();}
        byte[] after=new byte[size];need(currentProgram.getMemory().getBytes(a(0),after)==size&&Arrays.equals(code,after),"CODE mutation");
        println("W1_BATCH_DECOMPILE_PASS bank="+bank+" functions="+bodies.size()+" completed="+completed+" failed="+failed+" labels="+labels.size()+" instructions="+insCount+" call_edges="+edges+" memory_rows="+memRows+" code_unchanged=true");
    }
}
