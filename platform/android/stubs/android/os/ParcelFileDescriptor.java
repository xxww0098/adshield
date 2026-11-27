package android.os;

import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;

public class ParcelFileDescriptor implements Closeable {
    public FileDescriptor getFileDescriptor() { return null; }
    @Override public void close() throws IOException {}
}
