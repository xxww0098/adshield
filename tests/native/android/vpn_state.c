#include <jni.h>
#define VPN(name) Java_com_adshield_app_vpn_AdShieldVpnService_##name

JNIEXPORT void JNICALL VPN(nativeEnsureEngineReady)(JNIEnv *env, jclass cls) {}

JNIEXPORT void JNICALL VPN(nativeOnVpnStateChanged)(JNIEnv *env, jclass cls, jboolean active) {
    jclass test = (*env)->FindClass(env, "VpnRaceTest");
    jmethodID record = (*env)->GetStaticMethodID(env, test, "record", "(Z)V");
    (*env)->CallStaticVoidMethod(env, test, record, active);
}
