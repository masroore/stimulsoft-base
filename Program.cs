using Stimulsoft.Base;
using StiPatch;

// ---------------------------------------------------------------------------
// Stimulsoft Reports demo.
//
// No license key is required: the StiPatch library removes the engine's trial
// mechanism (see src/StiPatch/StiPatcher.cs for the root causes and the patches).
// Apply() must run before the first StiReport is created.
// ---------------------------------------------------------------------------
StiPatcher.Apply(StiPatchOptions.FromEnvironment(Console.WriteLine));

HarmonyTest.DemoRunner.Run(!string.IsNullOrEmpty(StiLicense.Key));
