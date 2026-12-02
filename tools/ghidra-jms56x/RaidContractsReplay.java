// W1b0 bounded original RAID descriptor caller and transfer-setup fragment.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.util.*;
import java.nio.file.*;
import java.io.*;
import java.security.*;
public class RaidContractsReplay extends GhidraScript {
 static final String SHA="1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac";
 int checks=0,steps=0,cases=0;
 void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);checks++;}
 Address a(String s,int n){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(n);}
 int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
 int m(EmulatorHelper e,String s,int n){return e.readMemoryByte(a(s,n))&255;}
 void w(EmulatorHelper e,String s,int n,int v){e.writeMemory(a(s,n),new byte[]{(byte)v});}
 void seed(EmulatorHelper e,int bank,int sp,int seed)throws Exception{
  byte[] ram=new byte[256];for(int i=0;i<256;i++)ram[i]=(byte)(i*17+seed);
  e.writeMemory(a("INTMEM",0),ram);e.writeRegister("ACC",seed);e.writeRegister("B",seed^0x53);
  e.writeRegister("PSW",(seed&0xe6)|(bank*8)|(Integer.bitCount(seed)&1));e.writeRegister("SP",sp);e.writeRegister("DPTR",0x1234);
 }
 void runCase(EmulatorHelper e,byte[] code,BufferedWriter out,int kind,int bank,int sp,int i,int k,int seed,int tail)throws Exception{
  seed(e,bank,sp,seed);TreeMap<Integer,Integer> x=new TreeMap<>();
  if(kind==0){
   w(e,"INTMEM",0x29,i);w(e,"INTMEM",0x43,0xc8);w(e,"INTMEM",0x44,0);w(e,"INTMEM",0x46,0xc9);w(e,"INTMEM",0x47,0);
   w(e,"SFR",0x92,seed^0xa5);w(e,"SFR",0x80,tail*16);
   x.put(0xec81,0xff);x.put(0xec18,0);x.put(0xec19,0);x.put(0xeb3d+i,k);x.put(0xeae4+i,seed%3);
   int dst=0xe5a4+60*k;
   for(int j=0;j<60;j++)x.put(dst+j,0x55);
   for(int j=0;j<123;j++)x.put(0xc800+j,seed==0?0:seed==1?65:((j%7)==6?0:65+(j+seed)%26));
   for(int j=0;j<20;j++)x.put(0xc900+j,(j*17+seed)&255);
  }else{
   w(e,"SFR",0x9b,i);w(e,"SFR",0x9c,k);w(e,"SFR",0xb6,seed);w(e,"SFR",0xfe,0x55);w(e,"SFR",0xff,0xaa);
   x.put(0xf781,0);x.put(0xe78c,0x25);x.put(0xfc84,0x55);x.put(0xfc85,0xaa);
   for(int j=0;j<4;j++)x.put(0xeab8+4*i+j,seed==255?255:((seed+j*31)&255));
  }
  for(var v:x.entrySet())w(e,"EXTMEM",v.getKey(),v.getValue());
  int start=kind==0?0x4330:0x72c6,end=kind==0?0x4339:0x72fa;
  e.writeRegister(e.getPCRegister(),start);int n=0,peak=sp;
  StringBuilder trace=new StringBuilder();Set<Integer> callees=new TreeSet<>();
  while(e.getExecutionAddress().getOffset()!=end&&n<12000){
   int pc=(int)e.getExecutionAddress().getOffset(),op=code[pc]&255,dp=reg(e,"DPTR");
   if(op==0x12)callees.add(((code[pc+1]&255)<<8)|(code[pc+2]&255));
   need(op!=0xe2&&op!=0xe3&&op!=0xf2&&op!=0xf3,"paged MOVX");
   if(op==0xe0||op==0xf0)need(x.containsKey(dp),"unexpected XDATA "+Integer.toHexString(dp)+" pc "+Integer.toHexString(pc));
   need(e.step(monitor),"step "+Integer.toHexString(pc)+" "+e.getLastError());n++;peak=Math.max(peak,reg(e,"SP"));
   if(op==0xe0||op==0xf0)trace.append(String.format("%c%04X:%02X,",op==0xe0?'R':'W',dp,op==0xe0?reg(e,"ACC"):m(e,"EXTMEM",dp)));
  }
  need(e.getExecutionAddress().getOffset()==end&&reg(e,"SP")==sp,"boundary/frame");
  need((reg(e,"PSW")&24)==bank*8,"bank unchanged");
  StringBuilder ram=new StringBuilder(),mem=new StringBuilder(),call=new StringBuilder();
  for(int j=0;j<256;j++)ram.append(String.format("%02X",m(e,"INTMEM",j)));
  for(int j:x.keySet())mem.append(String.format("%04X:%02X,",j,m(e,"EXTMEM",j)));
  for(int j:callees)call.append(String.format("%04X,",j));
  out.write(String.format("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%02X\t%02X\t%02X\t%04X\t%02X\t%02X\t%s\t%s\t%s\t%s\n",kind,bank,sp,i,k,seed,tail,n,peak,reg(e,"ACC"),reg(e,"B"),reg(e,"PSW"),reg(e,"DPTR"),m(e,"SFR",0xfe),m(e,"SFR",0xff),ram,mem,trace,call));
  steps+=n;cases++;
 }
 public void run()throws Exception{
  need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"profile");
  byte[] code=new byte[44540];need(currentProgram.getMemory().getBytes(a("CODE",0),code)==code.length,"code");
  need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(SHA),"baseline");
  need(code[0x4336]==0x12&&(code[0x4337]&255)==0x78&&(code[0x4338]&255)==0x57,"actual caller");
  need((code[0x72f5]&255)==0x80&&(code[0x72f6]&255)==3,"fragment exit");
  EmulatorHelper e=new EmulatorHelper(currentProgram);
  try(BufferedWriter out=Files.newBufferedWriter(Path.of(getScriptArgs()[0]),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
   for(int bank=0;bank<4;bank++)for(int sp:new int[]{0x5f,0xa0})for(int i=0;i<3;i++)for(int k:new int[]{0,5})for(int seed:new int[]{0,1,0x35,255})for(int tail=0;tail<2;tail++){monitor.checkCancelled();runCase(e,code,out,0,bank,sp,i,k,seed,tail);}
   for(int bank=0;bank<4;bank++)for(int sp:new int[]{0x5f,0xa0})for(int i=0;i<3;i++)for(int k=0;k<8;k++)for(int seed:new int[]{0,1,0x35,255}){monitor.checkCancelled();runCase(e,code,out,1,bank,sp,i,k,seed,0);}
  }finally{e.dispose();}
  println("RAID_CONTRACTS_GHIDRA_PASS cases="+cases+" steps="+steps+" checks="+checks);
 }
}