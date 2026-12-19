package com.takahide26.snoop;
import java.io.*;
import java.nio.*;
import java.util.*;
import java.util.zip.*;
public class ParserTest {
    public static void main(String[] args)throws Exception {
        byte[] frame={2,1,0x20,9,0,5,0,4,0,0x12,0x34,0x12,(byte)0xab,(byte)0xcd};
        ByteArrayOutputStream raw=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(raw);out.write(SnoopParser.HEADER);
        out.writeInt(frame.length);out.writeInt(frame.length);out.writeInt(0);out.writeInt(0);out.writeLong(SnoopParser.EPOCH+123456000L);out.write(frame);
        byte[] bytes=raw.toByteArray();
        SnoopParser.Capture c=SnoopParser.load(new ByteArrayInputStream(bytes));
        check(c.packets.size()==1,"packet count");
        SnoopParser.Packet p=c.packets.get(0);
        check(p.handle==0x1234&&p.connection==1&&p.kind.equals("ATT Write Request")&&p.value().equals("AB CD")&&p.direction().equals("TX")&&p.time==123456,"ATT fields");
        ByteArrayOutputStream buf=new ByteArrayOutputStream();try(ZipOutputStream z=new ZipOutputStream(buf)){z.putNextEntry(new ZipEntry("FS/data/misc/bluetooth/logs/btsnoop_hci.log"));z.write(bytes);z.closeEntry();}
        check(SnoopParser.load(new ByteArrayInputStream(buf.toByteArray())).packets.size()==1,"ZIP decode");
        for(int version=1;version<=2;version++){
            ByteArrayOutputStream compressed=new ByteArrayOutputStream();
            ByteBuffer header=ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN);header.put((byte)version).putLong(123456000L);
            compressed.write(header.array());
            try(DeflaterOutputStream def=new DeflaterOutputStream(compressed)){
                ByteBuffer rec=ByteBuffer.allocate(version==1?7:9).order(ByteOrder.LITTLE_ENDIAN);rec.putShort((short)frame.length);if(version==2)rec.putShort((short)frame.length);rec.putInt(0);rec.put((byte)0x21);def.write(rec.array());def.write(frame,1,frame.length-1);
            }
            String s="--- BEGIN:BTSNOOP_LOG_SUMMARY ---\n"+Base64.getEncoder().encodeToString(compressed.toByteArray())+"\n--- END:BTSNOOP_LOG_SUMMARY ---\n";
            c=SnoopParser.load(new ByteArrayInputStream(s.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            check(c.summary&&c.packets.get(0).handle==0x1234&&c.packets.get(0).time==123456,"summary v"+version);
        }
        check(SnoopParser.parse(Arrays.copyOf(bytes,bytes.length-1)).partial,"truncated file");
        try{SnoopParser.load(new ByteArrayInputStream(new byte[]{1,2,3}));throw new AssertionError("invalid accepted");}catch(IOException expected){}
        System.out.println("PASS: raw HCI, ATT, ZIP, BTSNOOZ v1/v2, truncated and invalid input");
    }
    static void check(boolean c,String msg){if(!c)throw new AssertionError(msg);}
}
