// Import exact qualified W1 leaf ABI masks as entry comments; never assign prototypes.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class W1ABIAnnotate extends GhidraScript {
    static final String[] CODE={"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac","dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac"};
    static final String[] CONTRACT={"5971ff7732ed3f4585b71d22e9fdbddab382010666d7172e2c5cd0dc37c77d9f","493f3bca2ba87371060fd73257e7d327d8699b7d5be6e1213353b80ddccdefbb"};
    static final String[] REFUSED={"c6562b584d1bc5807fb2dfe8ea0c53c21c7aef350647bd9ed482ccc699339e3d","f2d0fcbc85c04410030833b7b51d8dc9b1b9c373d065bdb4242aa6b1da61bae9"};
    static final Set<String> NAMES=Set.of("ACC","B","DPTR","PSW","SP","R0","R1","R2","R3","R4","R5","R6","R7");
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    int hex(String s){return Integer.parseInt(s,16);}
    public void run()throws Exception{
        String[] args=getScriptArgs();need(args.length==3,"bank contracts refused");
        int bank=Integer.parseInt(args[0]);need(bank==0||bank==1,"view bank");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"W1 profile");
        byte[] code=new byte[bank==0?44540:10236];
        need(currentProgram.getMemory().getBytes(a(0),code)==code.length&&sha(code).equals(CODE[bank]),"original identity");
        Path ct=Path.of(args[1]),rf=Path.of(args[2]);
        need(sha(Files.readAllBytes(ct)).equals(CONTRACT[bank])&&sha(Files.readAllBytes(rf)).equals(REFUSED[bank]),"unqualified ABI evidence");
        List<String> rows=Files.readAllLines(ct),ref=Files.readAllLines(rf);
        need(rows.get(0).equals("entry\tPSW_bank\tlocation\twidth\tmay_read_before_write\tmay_write\tdefinitely_written\tentry_value\tentry_mask\texit_value\texit_mask\tpreserved_free_mask"),"contract header");
        need(ref.get(0).equals("entry\tPSW_bank\treason"),"refused header");
        TreeMap<Integer,TreeMap<Integer,TreeMap<String,String[]>>> entries=new TreeMap<>();
        TreeMap<Integer,TreeMap<Integer,String>> refused=new TreeMap<>();
        for(String row:rows.subList(1,rows.size())){
            String[] f=row.split("\t",-1);need(f.length==12,"contract row");
            int pc=hex(f[0]),rb=Integer.parseInt(f[1]),width=Integer.parseInt(f[3]);
            need(pc>=0&&pc<code.length&&rb>=0&&rb<4&&NAMES.contains(f[2])&&width==(f[2].equals("DPTR")?2:1),"entry scope");
            for(int i=4;i<=6;i++)need(f[i].equals("0")||f[i].equals("1"),"flag");
            for(int i=7;i<=11;i++)need(f[i].matches("[0-9A-F]{"+(width*2)+"}"),"mask format");
            need((hex(f[7])&~hex(f[8]))==0&&(hex(f[9])&~hex(f[10]))==0&&(hex(f[11])&hex(f[8]))==0,"mask validity");
            var loc=entries.computeIfAbsent(pc,k->new TreeMap<>()).computeIfAbsent(rb,k->new TreeMap<>());
            need(loc.put(f[2],f)==null,"duplicate location");
        }
        for(String row:ref.subList(1,ref.size())){
            String[] f=row.split("\t",-1);need(f.length==3,"refused row");
            int pc=hex(f[0]),rb=Integer.parseInt(f[1]);need(entries.containsKey(pc)&&rb>=0&&rb<4&&!entries.get(pc).containsKey(rb)&&!f[2].isBlank(),"refused context");
            need(refused.computeIfAbsent(pc,k->new TreeMap<>()).put(rb,f[2])==null,"duplicate refusal");
        }
        int contexts=0;
        TreeMap<Integer,String> comments=new TreeMap<>();
        for(var e:entries.entrySet()){
            int pc=e.getKey();StringBuilder b=new StringBuilder("W07 conditional W1 leaf ABI; single DPTR, entry SP=A2 with intact frame. Read-before-write is NOT a parameter. Masks are model results, not physical ABI. Native SFR exclusions remain.\n");
            for(int rb=0;rb<4;rb++){
                var loc=e.getValue().get(rb);
                b.append("PSW bank ").append(rb).append(": ");
                if(loc==null){String why=refused.getOrDefault(pc,new TreeMap<>()).get(rb);need(why!=null,"missing context");b.append("REFUSED ").append(why).append("\n");continue;}
                need(loc.keySet().equals(NAMES),"location inventory");contexts++;
                List<String> reads=new ArrayList<>(),writes=new ArrayList<>(),defs=new ArrayList<>(),known=new ArrayList<>(),preserved=new ArrayList<>();
                for(var l:loc.entrySet()){
                    String n=l.getKey();String[] f=l.getValue();
                    if(f[4].equals("1"))reads.add(n);if(f[5].equals("1"))writes.add(n);if(f[6].equals("1"))defs.add(n);
                    if(hex(f[10])!=0)known.add(n+"="+f[9]+"/"+f[10]);if(hex(f[11])!=0)preserved.add(n+"="+f[11]);
                }
                b.append("may-read-before-write ").append(reads).append("; may-write ").append(writes).append("; definitely-written ").append(defs).append("\n");
                b.append("  known exit value/mask ").append(known).append("; preserved free-bit masks ").append(preserved).append("\n");
            }
            comments.put(pc,b.toString().stripTrailing());
        }
        need(entries.size()==(bank==0?243:13)&&contexts==(bank==0?921:46),"coverage");
        int before=currentProgram.getFunctionManager().getFunctionCount(),changed=0,unchanged=0;
        for(var e:comments.entrySet()){
            Address at=a(e.getKey());
            // Comments intentionally do not claim a unique function body.
            String old=currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,at);
            if(old!=null&&old.contains(e.getValue()))unchanged++;
            else{currentProgram.getListing().setComment(at,CodeUnit.PRE_COMMENT,old==null||old.isEmpty()?e.getValue():old+"\n"+e.getValue());changed++;}
            need(currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT,at).contains(e.getValue()),"comment readback");
        }
        byte[] after=new byte[code.length];
        need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after)&&currentProgram.getFunctionManager().getFunctionCount()==before,"CODE/function mutation");
        println("W1_ABI_ANNOTATE_PASS bank="+bank+" entries="+entries.size()+" contexts="+contexts+" changed="+changed+" unchanged="+unchanged+" functions_unchanged=true code_unchanged=true");
    }
}
