// Architectural alias regression, not a physical SFR latch/IRQ routing test.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
public class BankBitAliasTest extends GhidraScript {
    int checks=0,steps=0;
    Address a(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void check(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    void set(EmulatorHelper e,String s,int v){e.writeRegister(s,v);}
    int get(EmulatorHelper e,String s,int p){return e.readMemoryByte(a(s,p))&255;}
    void put(EmulatorHelper e,String s,int p,int v){e.writeMemory(a(s,p),new byte[]{(byte)v});}
    void step(EmulatorHelper e,int pc,int next)throws Exception{
        e.writeRegister(e.getPCRegister(),pc);
        check(e.step(monitor),"step "+Integer.toHexString(pc)+": "+e.getLastError());steps++;
        check(e.getExecutionAddress().equals(a("CODE",next)),"next PC at "+Integer.toHexString(pc));
    }
    public void run()throws Exception{
        String lang=currentProgram.getLanguageID().toString();
        check(lang.contains("-alias-experimental")||lang.contains("-alu-experimental"),"wrong profile");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            for(int bank=0;bank<4;bank++)for(int rn=0;rn<8;rn++){
                int pos=bank*8+rn,pc=rn*16;
                for(int i=0;i<32;i++)put(e,"INTMEM",i,i^0x55);
                set(e,"PSW",bank*8);set(e,"ACC",0x91);
                step(e,pc,pc+2);check(get(e,"INTMEM",pos)==0x73,"MOV Rn,#");
                for(int i=0;i<32;i++)if(i!=pos)check(get(e,"INTMEM",i)==(i^0x55),"inactive cell changed");
                step(e,pc+2,pc+3);check(reg(e,"ACC")==0x73,"MOV A,Rn");
                put(e,"INTMEM",pos,0x42);step(e,pc+2,pc+3);check(reg(e,"ACC")==0x42,"direct RAM aliases register");
                step(e,pc+3,pc+5);check(get(e,"INTMEM",0x60)==0x42,"MOV direct,Rn");
                put(e,"INTMEM",0x60,0x88);step(e,pc+5,pc+7);check(get(e,"INTMEM",pos)==0x88,"MOV Rn,direct");
                step(e,pc+7,pc+8);check(get(e,"INTMEM",pos)==0x89,"INC Rn");
                step(e,pc+8,pc+12);check(get(e,"INTMEM",pos)==0x88,"DJNZ Rn");
                step(e,pc+12,pc+13);check(reg(e,"ACC")==0x88&&get(e,"INTMEM",pos)==0x42,"XCH Rn");
            }
            // Indirect Ri must use the active register bank and access all 256 IRAM bytes.
            for(int bank=0;bank<4;bank++)for(int ri=0;ri<2;ri++)for(int target:new int[]{0,bank*8+ri,0x40,0x80,0xff}){
                int pc=0x100+ri*8;
                set(e,"PSW",bank*8);put(e,"INTMEM",bank*8+ri,target);
                set(e,"ACC",0x6a);
                step(e,pc,pc+1);check(get(e,"INTMEM",target)==0x6a,"MOV @Ri,A");
                put(e,"INTMEM",bank*8+ri,target);
                int expect=get(e,"INTMEM",target);
                step(e,pc+1,pc+2);check(reg(e,"ACC")==expect,"MOV A,@Ri");
                e.writeRegister(e.getPCRegister(),pc+2);
                check(!e.step(monitor)&&e.getLastError().contains("jms_paged_movx_read"),"paged MOVX not opaque");
            }
            // All A8 latch values and all 8 bits, plus all bit-addressable IRAM bytes.
            for(int group=0;group<17;group++)for(int bit=0;bit<8;bit++){
                boolean ie=group==16;int addr=ie?0xa8:0x20+group;
                String space=ie?"SFR":"INTMEM";
                int idx=group*8+bit,pc=0x200+idx*16,mask=1<<bit;
                for(int v=0;v<256;v++){
                    put(e,space,addr,v);step(e,pc,pc+2);check(get(e,space,addr)==(v|mask),"SETB");
                    put(e,space,addr,v);step(e,pc+2,pc+4);check(get(e,space,addr)==(v&~mask),"CLR");
                    put(e,space,addr,v);step(e,pc+4,pc+6);check(get(e,space,addr)==(v^mask),"CPL");
                    put(e,space,addr,v);set(e,"PSW",0);step(e,pc+6,pc+8);check((reg(e,"PSW")>>7)==((v>>bit)&1),"MOV C,bit");
                    put(e,space,addr,v);set(e,"PSW",0x80);step(e,pc+8,pc+10);check(get(e,space,addr)==(v|mask),"MOV bit,C set");
                    put(e,space,addr,v);set(e,"PSW",0);step(e,pc+8,pc+10);check(get(e,space,addr)==(v&~mask),"MOV bit,C clear");
                    put(e,space,addr,v);step(e,pc+10,(v&mask)==0?pc+13:pc+15);
                    check(get(e,space,addr)==(v&~mask),"JBC clears taken only");
                }
            }
        }finally{e.dispose();}
        println("BANK_BIT_ALIAS_PASS checks="+checks+" steps="+steps);
    }
}
