# Keep annotations needed by Tauri v2 mobile plugins (permissions, commands, callbacks)
-keepattributes *Annotation*,RuntimeVisibleAnnotations,Signature

# Keep SimpleDroidBLE and SimpleDroidBridge classes/methods/fields resolved via JNI
-keep class org.simpleble.** { *; }
-keep interface org.simpleble.** { *; }
-keep enum org.simpleble.** { *; }
-keepclassmembers class org.simpleble.** { *; }
-dontwarn org.simpleble.**

# Keep Flying BLE plugin classes, commands, callbacks, and InvokeArg DTOs
-keep class com.flying.plugin.ble.** { *; }
