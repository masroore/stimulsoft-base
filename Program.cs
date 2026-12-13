using Stimulsoft.Base;
using harmony_test;

// ---------------------------------------------------------------------------
// Stimulsoft Reports demo.
//
// No license key is required: StiPatcher removes the engine's trial mechanism
// (see src/harmony_test/StiPatcher.cs for the root causes and the patches).
// ---------------------------------------------------------------------------
_ = new StiPatcher();

HarmonyTest.DemoRunner.Run(!string.IsNullOrEmpty(StiLicense.Key));
