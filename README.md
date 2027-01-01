# ques3sunlocker-python
This unlocks the bootloader for the quest 3s on build: 4183210031400610


This python file unlocks bootloaders for quest 3s on 4183210031400610. It has the EnforceBootCountLimit bypass so it wont auto relock after a few reboots.

THIS WILL WIPE EVERYTHING REMEMBER TO BACK UP IF YOU WANT YOUR DATA.
DOES NOT INCLUDE ROOT

Requirements:
-Python installed
-CMD or Terminal
-ADB Debugging enabled on quest3s
-USB Cable

Instructions:
NOTE: Back up all your boot.img, system, system_ext, vendor,vendor_boot, and vbmeta if you ever want to return to stock to use meta horizon again with full functionality. You need to relock for it to work

1. Temproot your device via eureka root or other way you usually root (Root binaries and images are not in this repo)
2. Push cc_passthrough and rpmb_dump from /assets/device using
adb push /assets/device/cc_passthrough /local/data/tmp and
adb push /assets/device/rpmb_dump /local/data/tmp
3. Run the panther_bypass_unlock.py
4. Should reset and reboot once or twice then itll say factory reset, rest your data

To relock
Reboot device if temp rooted or flash stock boot image if persistent
and run

python3 panther_relock.py from the directory
 
Preconditions the script checks
The device must be on Android/ADB with:
- ro.product.device=panther
- ro.build.version.incremental=4183210031400610
- ro.boot.flash.locked=0
- ro.boot.verifiedbootstate=orange
- stock boot_a/boot_b, vbmeta_a/vbmeta_b, system_a/system_b matching assets/q3_builds.json
It runs cc_passthrough on port 39527, forwards ADB TCP 39527, performs stage-0, dumps RPMB, and calls perform_relock.

Fastboot commands the script prints after relocking

- adb reboot bootloader
- fastboot oem device-info
  Expect the locked flags to be restored / green.

Then, because relocking changes the Keymaster-bound /data encryption state:
- fastboot erase metadata userdata vision misc
- fastboot reboot
Earlier generic fastboot verification commands
- adb reboot bootloader
- fastboot oem device-info
- fastboot getvar all
Earlier notes also referenced fastboot oem device-info to check unlocked: no / green after relock. The standard fastboot flashing lock / fastboot oem lock was not the path used by panther_relock.py; this device used the Keymaster/RPMB relock because of the custom unlock path.
Again: only run these when stock boot, vbmeta, and system are restored, and be aware the factory wipe erases /data


META HORIZON APP PAIRING WILL STOP WORKING so use privatequest or use AI to help you to remove it

IF YOU REALLY NEED TO RELOCK, REMEMBER TO FLASH EVERY PARTITION YOU MODIFIED BACK TO STOCK.
