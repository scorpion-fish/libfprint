#!/usr/bin/python3
import traceback
import sys
import gi
gi.require_version('FPrint', '2.0')
from gi.repository import FPrint, GLib
sys.excepthook = lambda *args: (traceback.print_exception(*args), sys.exit(1))
ctx = GLib.main_context_default()
c = FPrint.Context()
c.enumerate()
devices = c.get_devices()
d = devices[0]
del devices
assert d.get_driver() == "elanmoc2"
assert not d.has_feature(FPrint.DeviceFeature.CAPTURE)
assert d.has_feature(FPrint.DeviceFeature.IDENTIFY)
assert d.has_feature(FPrint.DeviceFeature.STORAGE)
d.open_sync()
template = FPrint.Print.new(d)
def enroll_progress(*args):
    if len(args) > 1:
        print("enroll progress stage: ", args[1])
def identify_done(dev, res):
    global identified
    identified = True
    match, print_found = dev.identify_finish(res)
    print("MATCH FOUND!" if match else "NO MATCH FOUND")
# Enroll
print("--- ENROLLING ---")
p = d.enroll_sync(template, None, enroll_progress, None)
print("--- ENROLL DONE ---")
# List
print("--- LISTING ---")
stored = d.list_prints_sync()
print(f"--- LIST DONE: Found {len(stored)} prints ---")
# Verify
print("--- VERIFYING ---")
verify_res, verify_print = d.verify_sync(p)
print(f"--- VERIFY DONE: Result {verify_res} ---")
# Identify
print("--- ASYNC IDENTIFYING ---")
identified = False
deserialized_prints = [FPrint.Print.deserialize(sp.serialize()) for sp in stored]
d.identify(deserialized_prints, callback=identify_done)
while not identified:
    ctx.iteration(True)
print("--- IDENTIFY DONE ---")
# Delete
print("--- DELETING ---")
p_to_delete = next((sp for sp in stored if sp.equal(p)), None)
if p_to_delete:
    d.delete_print_sync(p_to_delete)
    print("--- DELETE DONE ---")
d.close_sync()
