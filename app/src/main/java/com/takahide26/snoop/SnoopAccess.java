package com.takahide26.snoop;
import android.os.ParcelFileDescriptor;
import java.io.File;
public class SnoopAccess extends ISnoopAccess.Stub {
    public ParcelFileDescriptor openLog() {
        String[] paths = {"/data/misc/bluetooth/logs/btsnoop_hci.log", "/data/log/bt/btsnoop_hci.log",
            "/sdcard/MIUI/debug_log/common/com.android.bluetooth/btsnoop_hci.log", "/sdcard/btsnoop_hci.log"};
        for (String p : paths) {
            try { return ParcelFileDescriptor.open(new File(p), ParcelFileDescriptor.MODE_READ_ONLY); }
            catch (Exception ignored) {}
        }
        return null;
    }
    public void destroy() { System.exit(0); }
}
