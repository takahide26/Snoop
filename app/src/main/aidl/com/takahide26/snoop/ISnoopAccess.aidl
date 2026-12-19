package com.takahide26.snoop;
import android.os.ParcelFileDescriptor;
interface ISnoopAccess {
    ParcelFileDescriptor openLog() = 1;
    void destroy() = 16777114;
}
