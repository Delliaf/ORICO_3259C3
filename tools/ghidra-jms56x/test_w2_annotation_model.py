#!/usr/bin/env python3
"""Compile the actual script against a minimal transaction test double, NOT Ghidra.
Synthetic mode replaces only the CODE identity constant in a temporary copy.
Optional owner-local mode tests unchanged source using an exact verified backup.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parent
CODE='2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'
BACKUP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
RAW='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
PLAN='75474b29eadc969e1524060d53506a8272c7e6a263a3367a134974c5bf839437'

def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)

STUBS={
'ghidra/program/model/address/Address.java':'''package ghidra.program.model.address;
public record Address(int offset) {}''',
'ghidra/program/model/listing/CodeUnit.java':'''package ghidra.program.model.listing;
public class CodeUnit { public static final int PRE_COMMENT=1; }''',
'ghidra/app/script/GhidraScript.java':'''package ghidra.app.script;
import ghidra.program.model.address.Address;
import java.util.*;
public abstract class GhidraScript {
    public Model currentProgram; public String[] args; public String message="";
    public Monitor monitor=new Monitor();
    public String[] getScriptArgs(){return args;}
    public boolean isRunningHeadless(){return currentProgram.headless;}
    public void end(boolean ok){if(!ok)throw new AssertionError("unexpected outer abort");currentProgram.outer=false;}
    public void println(String s){message=s;}
    public abstract void run()throws Exception;
    public static class Monitor {
        public int remaining=1000;
        public void checkCancelled()throws Exception{if(--remaining==0)throw new Exception("cancelled");}
    }
    public static class Model {
        public final byte[] code; public Map<Address,String> comments=new TreeMap<>(Comparator.comparingInt(Address::offset));
        public String language="8051:BE:16:JMS56x-W2-alu-experimental";
        public int functions=7,starts,ends,writes,interior=-1,failAfter=-1,driftAfter=-1;
        public boolean active,shortRead,mutateFunctions,ignoreWrite,changeCode,outer=true,headless=true,unrelated;
        public Object getCurrentTransactionInfo(){return active||outer||unrelated?this:null;}
        private Map<Address,String> saved; private byte[] savedCode;private int savedFunctions;
        public Model(byte[] b){code=b.clone();}
        public String getLanguageID(){return language;}
        public Model getAddressFactory(){return this;}
        public Model getDefaultAddressSpace(){return this;}
        public Address getAddress(int pc){return new Address(pc);}
        public Model getMemory(){return this;}
        public int getBytes(Address a,byte[] b){System.arraycopy(code,a.offset(),b,0,b.length);return shortRead?b.length-1:b.length;}
        public Model getListing(){return this;}
        public Model getFunctionManager(){return this;}
        public int getFunctionCount(){return functions;}
        public record Instruction(Address address){public Address getAddress(){return address;}}
        public Instruction getInstructionContaining(Address a){return new Instruction(a.offset()==interior?new Address(interior-1):a);}
        public String getComment(int type,Address a){if(!active)throw new AssertionError("comment preflight outside transaction");return comments.get(a);}
        public void setComment(Address a,int type,String s)throws Exception{
            if(!active)throw new AssertionError("outside transaction");writes++;
            if(writes==failAfter)throw new Exception("injected write failure");
            if(!ignoreWrite)comments.put(a,s);
            if(mutateFunctions)functions++;
            if(changeCode)code[0]^=1;
            if(writes==driftAfter)comments.put(new Address(0x13),"simulated concurrent edit");
        }
        public int startTransaction(String name){if(active||outer||unrelated)throw new AssertionError("nested transaction");active=true;starts++;saved=new HashMap<>(comments);savedCode=code.clone();savedFunctions=functions;return 1;}
        public void endTransaction(int id,boolean ok){if(!active||id!=1)throw new AssertionError("transaction");if(!ok){comments.clear();comments.putAll(saved);System.arraycopy(savedCode,0,code,0,code.length);functions=savedFunctions;}active=false;ends++;}
    }
}''',
'Harness.java':'''import ghidra.app.script.GhidraScript.Model;
import ghidra.program.model.address.Address;
import java.nio.file.*;
import java.util.*;
public class Harness {
    static byte[] code;static String plan;static int tests;
    static void need(boolean b,String why){if(!b)throw new AssertionError(why);}
    static W2EvidenceAnnotate script(Model m,String p){var s=new W2EvidenceAnnotate();s.currentProgram=m;m.outer=true;s.args=new String[]{p};return s;}
    static Model model(){return new Model(code);}
    static void reject(Model m,String p,String reason,int cancel)throws Exception{
        var before=new HashMap<>(m.comments);var bytes=m.code.clone();int f=m.functions;
        var s=script(m,p);s.monitor.remaining=cancel;
        try{s.run();throw new AssertionError("accepted "+reason);}catch(Exception e){need(e.getMessage().contains(reason),"wrong failure: "+e);}
        need(before.equals(m.comments)&&Arrays.equals(bytes,m.code)&&f==m.functions&&!m.active&&m.starts==m.ends&&s.message.isEmpty(),"rollback "+reason);tests++;
    }
    public static void main(String[] args)throws Exception{
        code=Files.readAllBytes(Path.of(args[0]));plan=args[1];String bad=args[2];Address a=new Address(3);
        Model m=model();m.comments.put(a,"owner comment");var s=script(m,plan);s.run();need(m.comments.size()==23&&m.writes==23&&s.message.contains("changed=23 unchanged=0")&&m.comments.get(a).startsWith("owner comment\\n"),"first application");tests++;
        var notes=new HashMap<>(m.comments);s=script(m,plan);s.run();need(notes.equals(m.comments)&&m.writes==23&&s.message.contains("changed=0 unchanged=23"),"idempotent");tests++;
        m.comments.put(a,m.comments.get(a)+"\\nowner suffix");s=script(m,plan);s.run();need(m.writes==23&&m.comments.get(a).endsWith("owner suffix"),"suffix preserved");tests++;
        Model badm=model();badm.comments.put(a,notes.get(a)+"\\n"+notes.get(a));reject(badm,plan,"conflicting",1000);
        badm=model();badm.comments.put(a,"prefix"+notes.get(a).substring(notes.get(a).indexOf(W2EvidenceAnnotate.MARK)));reject(badm,plan,"conflicting",1000);
        badm=model();badm.comments.put(a,notes.get(a)+" altered");reject(badm,plan,"conflicting",1000);
        badm=model();badm.language="wrong";reject(badm,plan,"profile",1000);
        badm=model();badm.code[0]^=1;reject(badm,plan,"identity",1000);
        badm=model();badm.shortRead=true;reject(badm,plan,"identity",1000);
        reject(model(),bad,"plan identity",1000);
        badm=model();badm.headless=false;reject(badm,plan,"headless isolated",1000);
        badm=model();badm.unrelated=true;reject(badm,plan,"outer transaction remains",1000);
        badm=model();badm.interior=0x13;reject(badm,plan,"interior",1000);
        badm=model();badm.failAfter=2;reject(badm,plan,"write failure",1000);
        badm=model();badm.ignoreWrite=true;reject(badm,plan,"readback",1000);
        badm=model();badm.mutateFunctions=true;reject(badm,plan,"mutation",1000);
        badm=model();badm.changeCode=true;reject(badm,plan,"mutation",1000);
        badm=model();badm.driftAfter=1;reject(badm,plan,"changed since preflight",1000);
        reject(model(),plan,"cancelled",2);reject(model(),plan,"cancelled",26);reject(model(),plan,"cancelled",47);
        System.out.println("W2_ANNOTATION_TEST_DOUBLE_PASS cases="+tests);
    }
}'''
}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--backup',type=Path);a=ap.parse_args()
    plan=ROOT/'w2-evidence-comments.tsv';need(sha(plan.read_bytes())==PLAN,'plan identity')
    source=(ROOT/'W2EvidenceAnnotate.java').read_text();need(source.count(CODE)==1,'source CODE gate')
    if a.backup:
        need(sha(a.backup.read_bytes())==BACKUP,'backup identity')
        with zipfile.ZipFile(a.backup) as z:
            raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
            need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288,'raw identity')
        code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==CODE,'W2 identity');mode='original-local'
    else:
        code=bytes((i*17+3)&255 for i in range(0xdf65));source=source.replace(CODE,sha(code));mode='synthetic-code-gate-only'
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)
        for name,value in STUBS.items():
            f=p/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(value)
        (p/'W2EvidenceAnnotate.java').write_text(source);(p/'code.bin').write_bytes(code);(p/'bad.tsv').write_bytes(plan.read_bytes()+b'\n')
        subprocess.run(['javac','-Xlint:all','-Werror','-d',td,*[str(f) for f in p.rglob('*.java')]],check=True)
        subprocess.run(['java','-cp',td,'Harness',str(p/'code.bin'),str(plan),str(p/'bad.tsv')],check=True)
    print('mode='+mode+'; test double only; actual Ghidra NOT RUN')
if __name__=='__main__':main()
