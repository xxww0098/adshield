#include <jni.h>
#include <sys/socket.h>
#include <unistd.h>
#define VPN(name) Java_com_adshield_app_vpn_AdShieldVpnService_##name

JNIEXPORT void JNICALL VPN(nativeEnsureEngineReady)(JNIEnv *env, jclass cls) {}

JNIEXPORT void JNICALL VPN(nativeOnVpnStateChanged)(JNIEnv *env, jclass cls, jboolean active) {
    jclass test = (*env)->FindClass(env, "VpnRaceTest");
    jmethodID record = (*env)->GetStaticMethodID(env, test, "record", "(Z)V");
    (*env)->CallStaticVoidMethod(env, test, record, active);
}

JNIEXPORT jintArray JNICALL Java_VpnRaceTest_createSocketPair(JNIEnv *env, jclass cls) {
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        jclass ioe = (*env)->FindClass(env, "java/io/IOException");
        (*env)->ThrowNew(env, ioe, "socketpair failed");
        return NULL;
    }
    jintArray arr = (*env)->NewIntArray(env, 2);
    if (arr != NULL) {
        jint vals[2] = { fds[0], fds[1] };
        (*env)->SetIntArrayRegion(env, arr, 0, 2, vals);
    } else {
        close(fds[0]);
        close(fds[1]);
    }
    return arr;
}

JNIEXPORT jobject JNICALL Java_VpnRaceTest_wrapFd(JNIEnv *env, jclass cls, jint fd) {
    jclass fdClass = (*env)->FindClass(env, "java/io/FileDescriptor");
    jmethodID ctor = (*env)->GetMethodID(env, fdClass, "<init>", "()V");
    jfieldID fdField = (*env)->GetFieldID(env, fdClass, "fd", "I");
    jobject obj = (*env)->NewObject(env, fdClass, ctor);
    if (obj != NULL) {
        (*env)->SetIntField(env, obj, fdField, fd);
    }
    return obj;
}

JNIEXPORT void JNICALL Java_VpnRaceTest_closeFd(JNIEnv *env, jclass cls, jint fd) {
    if (fd >= 0) {
        close(fd);
    }
}
