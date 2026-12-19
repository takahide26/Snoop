package com.takahide26.snoop;
import java.io.*;
import java.nio.*;
import java.util.*;
import java.util.zip.*;
import java.nio.charset.StandardCharsets;

public final class SnoopParser {
    public static final long EPOCH = 0x00dcddb30f2f8000L;
    static final int LIMIT = 64*1024*1024;
    static final byte[] HEADER = {'b','t','s','n','o','o','p',0,0,0,0,1,0,0,3,(byte)234};
    public static class Packet {
        public int index, original, flags, drops, connection=-1, handle=-1, opcode=-1;
        public long time;
        public byte[] bytes, payload;
        public String kind="", info="";
        public String direction(){return (flags&1)==0?"TX":"RX";}
        public String hex(){return SnoopParser.hex(bytes);}
        public String value(){return SnoopParser.hex(payload);}
    }
    public static class Capture {
        public final List<Packet> packets=new ArrayList<>();
        public byte[] raw;
        public boolean partial, summary;
        public int linkType;
    }
    static int u(byte[] a,int i){return a[i]&255;}
    static int le(byte[] a,int i){return u(a,i)|(u(a,i+1)<<8);}
    static String h(int a){return String.format(Locale.ROOT,"0x%04X",a);}
    public static String hex(byte[] a){
        if(a==null)return "";
        char[] cs="0123456789ABCDEF".toCharArray();
        StringBuilder b=new StringBuilder(a.length*3);
        for(byte v:a){if(b.length()>0)b.append(' ');b.append(cs[(v>>4)&15]).append(cs[v&15]);}
        return b.toString();
    }
    static byte[] readBound(InputStream in,int max)throws IOException{
        ByteArrayOutputStream o=new ByteArrayOutputStream(); byte[] a=new byte[8192]; int n;
        while((n=in.read(a))!=-1){if(o.size()+n>max)throw new IOException("Capture exceeds 64 MiB safety limit");o.write(a,0,n);}
        return o.toByteArray();
    }
    public static Capture load(InputStream input)throws IOException{
        BufferedInputStream in=new BufferedInputStream(input);in.mark(16);
        byte[] head=new byte[8];int n=in.read(head);in.reset();
        if(n>=2&&head[0]=='P'&&head[1]=='K'){
            byte[] summary=null;
            try(ZipInputStream z=new ZipInputStream(in)){ZipEntry e;
                while((e=z.getNextEntry())!=null){
                    String name=e.getName().toLowerCase(Locale.ROOT);
                    if(!e.isDirectory() && (name.endsWith("btsnoop_hci.log")||name.endsWith(".btsnoop")))return parse(readBound(z,LIMIT));
                    if(summary==null&&!e.isDirectory()&&name.endsWith(".txt")&&name.contains("bugreport")){
                        try{summary=extractSummary(z);}catch(IOException ignored){}
                    }
                    z.closeEntry();
                }
            }
            if(summary!=null){Capture c=parse(summary);c.summary=true;return c;}
            throw new IOException("No Bluetooth snoop record in this ZIP. Enable full HCI snoop and create a new bug report.");
        }
        if(n==8&&Arrays.equals(head,Arrays.copyOf(HEADER,8)))return parse(readBound(in,LIMIT));
        Capture c=parse(extractSummary(in));c.summary=true;return c;
    }
    static byte[] extractSummary(InputStream in)throws IOException{
        BufferedReader r=new BufferedReader(new InputStreamReader(in,StandardCharsets.UTF_8)); String line;boolean inside=false;
        StringBuilder b=new StringBuilder();
        while((line=r.readLine())!=null){
            if(line.contains("BEGIN:BTSNOOP_LOG_SUMMARY")){inside=true;continue;}
            if(line.contains("END:BTSNOOP_LOG_SUMMARY")&&inside){
                try{return decodeSummary(Base64.getDecoder().decode(b.toString()));}
                catch(IllegalArgumentException x){throw new IOException("Invalid btsnooz summary",x);}
            }
            if(inside){if(b.length()+line.length()>LIMIT)throw new IOException("Summary too large");b.append(line.trim());}
        }
        throw new IOException("No btsnoop header or BTSNOOP_LOG_SUMMARY found");
    }
    static int type(int t)throws IOException{
        switch(t){case 0x20:return 1;case 0x11:case 0x21:return 2;case 0x12:case 0x22:return 3;case 0x10:return 4;case 0x17:case 0x2d:return 5;default:throw new IOException("Unknown btsnooz packet type "+t);}
    }
    // Android bug-report btsnooz v1/v2 format documented by AOSP's btsnooz.py.
    static byte[] decodeSummary(byte[] a)throws IOException{
        if(a.length<9||(a[0]!=1&&a[0]!=2))throw new IOException("Unsupported btsnooz version");
        int version=a[0], header=version==1?7:9;
        long time=ByteBuffer.wrap(a,1,8).order(ByteOrder.LITTLE_ENDIAN).getLong()+EPOCH;
        byte[] data=readBound(new InflaterInputStream(new ByteArrayInputStream(a,9,a.length-9)),LIMIT);
        ByteBuffer b=ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        while(b.hasRemaining()){
            if(b.remaining()<header)throw new IOException("Truncated btsnooz");
            int len=b.getShort()&65535;if(version==2)b.getShort();time-=Integer.toUnsignedLong(b.getInt());b.get();
            if(len<1||len-1>b.remaining())throw new IOException("Invalid btsnooz length");b.position(b.position()+len-1);
        }
        b.rewind();ByteArrayOutputStream out=new ByteArrayOutputStream();DataOutputStream d=new DataOutputStream(out);d.write(HEADER);
        while(b.hasRemaining()){
            int len=b.getShort()&65535, orig=version==2?b.getShort()&65535:len;
            time+=Integer.toUnsignedLong(b.getInt());int t=b.get()&255;
            if(out.size()+24L+len>LIMIT)throw new IOException("Decoded summary too large");
            d.writeInt(orig);d.writeInt(len);d.writeInt((t&0xf0)==0x10?1:0);d.writeInt(0);d.writeLong(time);d.writeByte(type(t));
            byte[] p=new byte[len-1];b.get(p);d.write(p);
        }
        return out.toByteArray();
    }
    public static Capture parse(byte[] a)throws IOException{
        if(a.length<16||!Arrays.equals(Arrays.copyOf(a,8),Arrays.copyOf(HEADER,8)))throw new IOException("Not a BTSnoop file");
        ByteBuffer b=ByteBuffer.wrap(a).order(ByteOrder.BIG_ENDIAN);b.position(8);if(b.getInt()!=1)throw new IOException("Unknown BTSnoop version");
        Capture c=new Capture();c.linkType=b.getInt();if(c.linkType!=1002&&c.linkType!=1001)throw new IOException("Unsupported link type "+c.linkType);
        c.raw=a;
        while(b.remaining()>0){
            if(b.remaining()<24){c.partial=true;break;}
            Packet p=new Packet();p.original=b.getInt();int len=b.getInt();p.flags=b.getInt();p.drops=b.getInt();p.time=(b.getLong()-EPOCH)/1000;
            if(len<0||len>b.remaining()||len>65536){c.partial=true;break;}
            p.bytes=new byte[len];b.get(p.bytes);p.index=c.packets.size()+1;decode(p,c.linkType);c.packets.add(p);
            if(c.packets.size()>=200000&&b.hasRemaining()){c.partial=true;break;}
        }
        return c;
    }
    static void decode(Packet p,int link){
        byte[] a=p.bytes;p.kind="HCI";if(a.length==0)return;
        int off=link==1002?1:0;
        int t=link==1002?u(a,0):((p.flags&2)!=0?((p.flags&1)!=0?4:1):2);
        if(t==1){p.kind="HCI Command";if(a.length>=off+3){p.opcode=le(a,off);p.info=h(p.opcode);p.payload=Arrays.copyOfRange(a,off+3,a.length);}return;}
        if(t==4){p.kind="HCI Event";if(a.length>=off+2){p.opcode=u(a,off);p.info=h(p.opcode);p.payload=Arrays.copyOfRange(a,off+2,a.length);}return;}
        if(t!=2){p.kind=t==3?"SCO":t==5?"ISO":"HCI unknown";return;}
        p.kind="ACL";if(a.length<off+4)return;int hdr=le(a,off);p.connection=hdr&4095;
        p.info="Conn "+h(p.connection);int pb=(hdr>>12)&3, acl=le(a,off+2);
        if(pb==1){p.info+=" · continuation";return;}
        if(a.length<off+9||acl<5)return;int l2len=le(a,off+4),cid=le(a,off+6);
        if(cid!=4){p.info+=" · CID "+h(cid);return;}
        int start=off+8,end=Math.min(a.length,Math.min(off+4+acl,start+l2len));
        if(start>=end)return;
        p.opcode=u(a,start);p.kind="ATT "+att(p.opcode);
        if(p.opcode==0x0a||p.opcode==0x0c||p.opcode==0x12||p.opcode==0x52||p.opcode==0x1b||p.opcode==0x1d||p.opcode==0x16||p.opcode==0x17){
            if(end>=start+3){p.handle=le(a,start+1);p.info+=" · Handle "+h(p.handle);p.payload=Arrays.copyOfRange(a,start+3,end);}
        }else p.payload=Arrays.copyOfRange(a,start+1,end);
        if((p.opcode==0x08||p.opcode==0x10)&&end>=start+7){
            int uuidLen=end-(start+5);
            if(uuidLen==2||uuidLen==16){
                byte[] uuid=Arrays.copyOfRange(a,start+5,end);for(int i=0,j=uuid.length-1;i<j;i++,j--){byte x=uuid[i];uuid[i]=uuid[j];uuid[j]=x;}
                p.info+=" · UUID "+hex(uuid).replace(" ","");
            }
        }
        if(end<start+l2len)p.info+=" · fragmented/truncated";
    }
    static String att(int op){switch(op){
        case 1:return "Error";case 2:return "MTU Request";case 3:return "MTU Response";case 4:return "Find Information Request";case 5:return "Find Information Response";case 8:return "Read By Type Request";case 9:return "Read By Type Response";case 10:return "Read Request";case 11:return "Read Response";case 12:return "Read Blob Request";case 13:return "Read Blob Response";case 16:return "Read By Group Type Request";case 17:return "Read By Group Type Response";case 18:return "Write Request";case 19:return "Write Response";case 22:return "Prepare Write Request";case 23:return "Prepare Write Response";case 24:return "Execute Write Request";case 25:return "Execute Write Response";case 27:return "Notification";case 29:return "Indication";case 30:return "Confirmation";case 0x52:return "Write Command";default:return h(op);}}
}
