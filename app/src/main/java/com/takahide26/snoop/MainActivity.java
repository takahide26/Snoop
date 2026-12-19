package com.takahide26.snoop;

import android.app.Activity;
import android.content.*;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.*;
import android.provider.Settings;
import android.text.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.concurrent.*;
import rikka.shizuku.Shizuku;

public class MainActivity extends Activity {
    static final int BG=0xff080a0d,CARD=0xff14191e,SURFACE=0xff1f272e,TXT=0xffe9f0f2,MUTED=0xff91a2ae,MINT=0xff78e5c5,BLUE=0xff82baff;
    static final int IMPORT=10, EXPORT_RAW=11,EXPORT_LOG=12,EXPORT_CSV=13, PERMISSION=20;
    final ExecutorService io=Executors.newSingleThreadExecutor();
    LinearLayout root,body; TextView status, count, source, tabs; ListView list; EditText search;
    final List<SnoopParser.Packet> visible=new ArrayList<>();
    SnoopParser.Capture capture; String label="",filter="All",query=""; boolean busy=false,home=true;
    PacketAdapter adapter; Uri pending; Shizuku.UserServiceArgs args; boolean bound=false; ISnoopAccess remote;
    final Shizuku.OnRequestPermissionResultListener perm=(code,result)->{if(code==PERMISSION&&result==PackageManager.PERMISSION_GRANTED)connect();else if(code==PERMISSION)setStatus("Shizuku permission denied");};
    final ServiceConnection connection=new ServiceConnection(){
        public void onServiceConnected(ComponentName n,IBinder b){remote=ISnoopAccess.Stub.asInterface(b);readRemote();}
        public void onServiceDisconnected(ComponentName n){remote=null;setStatus("Shizuku disconnected");}
    };
    @Override public void onCreate(Bundle state){
        super.onCreate(state);getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
        Shizuku.addRequestPermissionResultListener(perm);showHome();handleShare(getIntent());
    }
    @Override protected void onNewIntent(Intent i){super.onNewIntent(i);setIntent(i);handleShare(i);}
    void handleShare(Intent i){if(Intent.ACTION_SEND.equals(i.getAction())){Uri u=i.getParcelableExtra(Intent.EXTRA_STREAM);if(u!=null)load(u);}}
    int dp(float n){return (int)(n*getResources().getDisplayMetrics().density+.5f);}
    GradientDrawable bg(int color,int radius){GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
    LinearLayout column(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    LinearLayout row(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.HORIZONTAL);l.setGravity(Gravity.CENTER_VERTICAL);return l;}
    TextView text(String s,int sp,int color,boolean bold){TextView v=new TextView(this);v.setText(s);v.setTextSize(sp);v.setTextColor(color);if(bold)v.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));return v;}
    TextView action(String s,boolean primary,Runnable r){
        TextView v=text(s,14,primary?BG:TXT,true);v.setGravity(Gravity.CENTER);v.setMinHeight(dp(46));v.setPadding(dp(12),dp(10),dp(12),dp(10));v.setBackground(bg(primary?MINT:SURFACE,14));v.setOnClickListener(w->r.run());return v;
    }
    void add(LinearLayout l,View v,int bottom){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(bottom);l.addView(v,p);}
    void pair(LinearLayout parent,View a,View b){LinearLayout r=row();LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-2,1);p.rightMargin=dp(8);r.addView(a,p);r.addView(b,new LinearLayout.LayoutParams(0,-2,1));add(parent,r,10);}
    void base(String subtitle){
        root=column();root.setBackgroundColor(BG);root.setPadding(dp(18),dp(12),dp(18),dp(12));
        if(Build.VERSION.SDK_INT>=35) root.setOnApplyWindowInsetsListener((v,ins)->{android.graphics.Insets i=ins.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());root.setPadding(dp(18)+i.left,dp(12)+i.top,dp(18)+i.right,dp(12)+i.bottom);return ins;});
        setContentView(root);root.requestApplyInsets();
        LinearLayout bar=row();TextView title=text("Snoop",30,TXT,true);bar.addView(title,new LinearLayout.LayoutParams(0,-2,1));TextView info=action("Guide",false,this::showGuide);bar.addView(info);add(root,bar,2);add(root,text(subtitle,13,MUTED,false),16);
        body=column();root.addView(body,new LinearLayout.LayoutParams(-1,0,1));
    }
    void showHome(){
        home=true;base("Bluetooth packet analyzer");
        LinearLayout card=column();card.setPadding(dp(16),dp(15),dp(16),dp(15));card.setBackground(bg(CARD,20));
        source=text(capture==null?"NO CAPTURE":label,12,MINT,true);add(card,source,8);
        count=text(capture==null?"0 packets":capture.packets.size()+" packets",30,TXT,true);add(card,count,6);
        status=text(capture==null?"Import a log or read an available HCI file.":summary(),13,MUTED,false);add(card,status,12);
        pair(card,action("Import log",true,this::pick),action("Read HCI",false,this::shizuku));
        add(card,action("Developer options",false,this::developer),0);add(body,card,14);
        if(capture!=null){pair(body,action("Export .log",true,()->save(EXPORT_LOG,"text/plain","snoop-decoded.log")),action("Export raw",false,()->save(EXPORT_RAW,"application/octet-stream","btsnoop_hci.log")));add(body,action("Export CSV",false,()->save(EXPORT_CSV,"text/csv","snoop.csv")),12);}
        search=new EditText(this);search.setTextColor(TXT);search.setHintTextColor(MUTED);search.setTextSize(14);search.setSingleLine();search.setPadding(dp(14),dp(10),dp(14),dp(10));search.setBackground(bg(CARD,14));search.setHint("Search HEX, opcode, handle…");search.setText(query);add(body,search,9);
        LinearLayout filters=row();for(String f:new String[]{"All","ATT","TX","RX"}){TextView chip=action(f,filter.equals(f),()->{filter=f;showHome();});LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-2,1);p.rightMargin=dp(4);filters.addView(chip,p);}add(body,filters,10);
        list=new ListView(this);list.setBackgroundColor(BG);list.setDivider(null);list.setCacheColorHint(Color.TRANSPARENT);adapter=new PacketAdapter();list.setAdapter(adapter);
        body.addView(list,new LinearLayout.LayoutParams(-1,0,1));
        list.setOnItemClickListener((a,b,pos,id)->showPacket(visible.get(pos)));
        search.addTextChangedListener(new TextWatcher(){public void beforeTextChanged(CharSequence s,int a,int c,int f){} public void onTextChanged(CharSequence s,int st,int before,int c){query=s.toString();refresh();} public void afterTextChanged(Editable e){}});
        refresh();
    }
    String summary(){return (capture.summary?"Bug report summary · may be filtered":"HCI capture")+(capture.partial?" · incomplete decode":"")+" · "+visible.size()+" matches";}
    void refresh(){visible.clear();if(capture!=null){String q=query.trim().toUpperCase(Locale.ROOT);for(SnoopParser.Packet p:capture.packets){
        if(!filter.equals("All")&&!(filter.equals("ATT")?p.kind.startsWith("ATT"):p.direction().equals(filter)))continue;
        if(!q.isEmpty()&&!(p.kind+" "+p.info+" "+p.hex()).toUpperCase(Locale.ROOT).contains(q))continue;visible.add(p);
    }}if(adapter!=null)adapter.notifyDataSetChanged();if(capture!=null&&!busy&&status!=null)status.setText(summary());}
    final SimpleDateFormat timeFmt=new SimpleDateFormat("HH:mm:ss.SSS",Locale.ROOT);
    String time(SnoopParser.Packet p){return timeFmt.format(new Date(p.time));}
    String shortHex(SnoopParser.Packet p){String value=p.payload!=null?p.value():p.hex();return value.length()>108?value.substring(0,108)+"…":value;}
    class PacketAdapter extends BaseAdapter{
        public int getCount(){return visible.size();}public Object getItem(int i){return visible.get(i);}public long getItemId(int i){return visible.get(i).index;}
        public View getView(int pos,View old,android.view.ViewGroup parent){
            SnoopParser.Packet p=visible.get(pos);LinearLayout v=column();v.setPadding(dp(12),dp(10),dp(12),dp(10));v.setBackground(bg(CARD,12));AbsListView.LayoutParams lp=new AbsListView.LayoutParams(-1,-2);v.setLayoutParams(lp);
            LinearLayout r=row();TextView kind=text(p.direction()+"  ·  "+p.kind,14,p.direction().equals("TX")?BLUE:MINT,true);r.addView(kind,new LinearLayout.LayoutParams(0,-2,1));r.addView(text(time(p),11,MUTED,false));add(v,r,4);
            if(!p.info.isEmpty())add(v,text(p.info,12,MUTED,false),4);
            TextView hex=text(shortHex(p),12,TXT,false);hex.setTypeface(Typeface.MONOSPACE);add(v,hex,0);
            LinearLayout outer=column();outer.setPadding(0,0,0,dp(6));outer.addView(v);return outer;
        }
    }
    void showPacket(SnoopParser.Packet p){
        home=false;base("Packet #"+p.index);add(body,action("Back to capture",false,this::showHome),12);
        ScrollView sc=new ScrollView(this);LinearLayout detail=column();sc.addView(detail);body.addView(sc,new LinearLayout.LayoutParams(-1,0,1));
        add(detail,text(p.direction()+" · "+p.kind,23,MINT,true),8);add(detail,text(time(p)+" · "+p.bytes.length+" / "+p.original+" bytes",13,MUTED,false),12);
        add(detail,text(p.info,15,TXT,false),12);
        add(detail,text("PAYLOAD",12,MUTED,true),6);TextView v=text(p.value().isEmpty()?"—":p.value(),14,TXT,false);v.setTypeface(Typeface.MONOSPACE);v.setTextIsSelectable(true);add(detail,v,16);
        add(detail,text("RAW HCI FRAME",12,MUTED,true),6);TextView raw=text(p.hex(),14,TXT,false);raw.setTypeface(Typeface.MONOSPACE);raw.setTextIsSelectable(true);add(detail,raw,16);
        add(detail,action("Copy frame",true,()->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("HCI frame",p.hex()));}),8);
    }
    void showGuide(){
        home=false;base("Capture setup");ScrollView sc=new ScrollView(this);LinearLayout l=column();sc.addView(l);body.addView(sc,new LinearLayout.LayoutParams(-1,0,1));
        add(l,action("Back",false,this::showHome),15);
        add(l,text("01  Enable full snoop",20,TXT,true),6);add(l,text("Enable Bluetooth HCI snoop log in Developer options (Full if offered). Restart Bluetooth. Snoop reads existing logs; Android performs the capture.",15,MUTED,false),12);add(l,action("Open developer options",true,this::developer),20);
        add(l,text("02  Record the session",20,TXT,true),6);add(l,text("Connect your own accessory and perform the actions you want to inspect. Use Read HCI to try the Shizuku-accessible files.",15,MUTED,false),20);
        add(l,text("03  Import fallback",20,TXT,true),6);add(l,text("If Read HCI is denied, use Take bug report in Developer options. Share or save the report ZIP, then import it in Snoop. Some ROMs provide only filtered summaries.",15,MUTED,false),20);
        add(l,text("04  Export",20,TXT,true),6);add(l,text("Export raw capture for Wireshark or decoded LOG/CSV (all packets, not just the current filter). Logs may contain private Bluetooth data. Share only captures you intend to disclose.",15,MUTED,false),20);
        add(l,text("Version 0.1.0 · offline",13,MUTED,false),0);
    }
    void developer(){try{startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));}catch(Exception e){setStatus("Open Developer options manually");}}
    void pick(){if(busy)return;Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.setType("*/*");i.addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(i,IMPORT);}
    void save(int code,String mime,String name){if(capture==null||busy)return;Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);i.setType(mime);i.addCategory(Intent.CATEGORY_OPENABLE);i.putExtra(Intent.EXTRA_TITLE,name);startActivityForResult(i,code);}
    @Override protected void onActivityResult(int req,int res,Intent data){super.onActivityResult(req,res,data);if(res!=RESULT_OK||data==null||data.getData()==null)return;Uri uri=data.getData();if(req==IMPORT)load(uri);else if(req>=EXPORT_RAW&&req<=EXPORT_CSV)export(req,uri);}
    void setStatus(String s){runOnUiThread(()->{if(status!=null&&home)status.setText(s);else Toast.makeText(this,s,Toast.LENGTH_LONG).show();});}
    void load(Uri u){if(busy)return;busy=true;setStatus("Decoding capture…");io.execute(()->{try(InputStream in=getContentResolver().openInputStream(u)){if(in==null)throw new IOException("Cannot open file");accept(SnoopParser.load(in),"IMPORTED CAPTURE");}catch(Exception e){fail(e);}});}
    void accept(SnoopParser.Capture c,String name){runOnUiThread(()->{busy=false;capture=c;label=name;filter="All";query="";showHome();});}
    void fail(Exception e){runOnUiThread(()->{busy=false;setStatus(e.getMessage()==null?e.getClass().getSimpleName():e.getMessage());});}
    void shizuku(){if(busy)return;try{if(!Shizuku.pingBinder()){setStatus("Start Shizuku first, or import a bug report.");return;}if(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){Shizuku.requestPermission(PERMISSION);return;}connect();}catch(Exception e){fail(e);}}
    void connect(){try{if(remote!=null){readRemote();return;}args=new Shizuku.UserServiceArgs(new ComponentName(this,SnoopAccess.class)).daemon(false).processNameSuffix("access").version(1);Shizuku.bindUserService(args,connection);bound=true;setStatus("Connecting to Shizuku…");}catch(Exception e){fail(e);}}
    void readRemote(){if(busy)return;busy=true;setStatus("Reading HCI log…");io.execute(()->{try{ParcelFileDescriptor fd=remote.openLog();if(fd==null)throw new IOException("HCI file inaccessible to Shizuku. Import a Bug Report ZIP instead.");try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(fd)){accept(SnoopParser.load(in),"SHIZUKU HCI FILE");}}catch(Exception e){fail(e);}});}
    static String csv(String v){return "\""+v.replace("\"","\"\"")+"\"";}
    void export(int code,Uri u){if(busy||capture==null)return;busy=true;SnoopParser.Capture c=capture;setStatus("Exporting…");io.execute(()->{
        try(OutputStream out=getContentResolver().openOutputStream(u,"w")){if(out==null)throw new IOException("Cannot write export");if(code==EXPORT_RAW)out.write(c.raw);
            else{BufferedWriter w=new BufferedWriter(new OutputStreamWriter(out,StandardCharsets.UTF_8));boolean csv=code==EXPORT_CSV;
                if(csv)w.write("index,epoch_ms,direction,type,connection,handle,opcode,info,payload_hex,raw_hex,original_length,flags,drops\n");else w.write("Snoop 0.1.0 | packets="+c.packets.size()+" | partial="+c.partial+" | summary="+c.summary+"\n");
                for(SnoopParser.Packet p:c.packets){if(csv)w.write(p.index+","+p.time+","+p.direction()+","+csv(p.kind)+","+p.connection+","+p.handle+","+p.opcode+","+csv(p.info)+","+csv(p.value())+","+csv(p.hex())+","+p.original+","+p.flags+","+p.drops+"\n");
                    else w.write("#"+p.index+" "+p.time+" "+p.direction()+" "+p.kind+" "+p.info+"\nPAYLOAD "+p.value()+"\nRAW "+p.hex()+"\n");}w.flush();}
            runOnUiThread(()->{busy=false;setStatus("Export complete");});
        }catch(Exception e){fail(e);}
    });}
    @Override public void onBackPressed(){if(!home)showHome();else super.onBackPressed();}
    @Override protected void onDestroy(){Shizuku.removeRequestPermissionResultListener(perm);if(bound&&args!=null){try{Shizuku.unbindUserService(args,connection,true);}catch(Exception ignored){}}io.shutdown();super.onDestroy();}
}
