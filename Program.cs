using Stimulsoft.Base;
using Stimulsoft.Patch;

// ---------------------------------------------------------------------------
// Stimulsoft Reports demo.
//
// No license key is required: the Stimulsoft.Patch library removes the engine's trial
// mechanism (see src/Stimulsoft.Patch/StiPatcher.cs for the root causes and the patches).
// Apply() must run before the first StiReport is created.
// ---------------------------------------------------------------------------
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));

HarmonyTest.DemoRunner.Run(!string.IsNullOrEmpty(StiLicense.Key));
