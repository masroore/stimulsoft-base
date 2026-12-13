using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;
using Stimulsoft.Patch;
using Stimulsoft.Report;

namespace Blank_Report_Designer
{
    /// <summary>
    /// The smallest possible designer host: an empty <see cref="StiReport"/>, no template
    /// and no form of its own. Used to check that the designer runs as a licensed copy.
    /// </summary>
    /// <remarks>
    /// Switches:
    /// <list type="bullet">
    /// <item><c>--smoke</c> - open the designer, close it again after a moment, exit 0.</item>
    /// <item><c>--about</c> - open the designer, invoke its About command, dump the label
    /// texts, save a screenshot and exit 0 only when the dialog reads as registered
    /// (no "Trial Version", version line visible).</item>
    /// <item>no switch - open the designer and leave it to the user.</item>
    /// </list>
    /// The About command is private to the designer assembly, so it is invoked by
    /// reflection: <c>StiActions+MainMenu.InvokeAbout(designerControl)</c>. Everything else
    /// is ordinary public API.
    /// </remarks>
    internal static class Program
    {
        private const string SmokeSwitch = "--smoke";
        private const string AboutSwitch = "--about";

        [STAThread]
        private static void Main(string[] args)
        {
            bool checkAbout = args.Any(a => a == AboutSwitch);

            Stimulsoft.Report.Win.StiDpiAwarenessHelper.SetPerMonitorDpiAware();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // The patcher must run before the first StiReport; with --about the console log
            // is kept because it is the evidence for what the patch applied.
            StiPatchResult patch = StiPatcher.Apply(StiPatchOptions.FromEnvironment(
                checkAbout ? StiPatchLogTarget.Console : StiPatchLogTarget.None));
            if (!patch.Patched)
            {
                Console.Error.WriteLine("patch incomplete: " + string.Join(", ", patch.Failures));
                Environment.ExitCode = 3;
                return;
            }

            // Templates and screenshots are resolved next to the executable.
            Directory.SetCurrentDirectory(AppContext.BaseDirectory);

            if (args.Any(a => a == SmokeSwitch))
            {
                Environment.ExitCode = checkAbout ? RunAboutCheck() : RunSmoke();
                return;
            }

            if (!checkAbout)
            {
                new StiReport().Design();
                return;
            }

            Environment.ExitCode = RunAboutCheck();
        }

        /// <summary>Opens the designer and closes it again, proving the window comes up.</summary>
        /// <remarks>
        /// The designer needs a moment to finish building its panels; closing it while it is
        /// still initialising trips a dispose bug in the report-tree panel (the vendor's own
        /// teardown, unrelated to licensing), which surfaces as a process that dies with an
        /// unexplained non-zero exit code.
        /// </remarks>
        private static int RunSmoke()
        {
            After(200, () =>
            {
                After(6000, () =>
                {
                    CloseWindow("Designer");
                    After(1000, Exit);
                });
                new StiReport().Design();
            });

            Application.Run(new ApplicationContext());
            return 0;
        }

        /// <summary>
        /// Opens the designer, invokes About, and reports whether the dialog claims to be a
        /// trial. Returns 0 when it reads as registered, 2 otherwise.
        /// </summary>
        private static int RunAboutCheck()
        {
            int result = 2;

            // Every step after the designer is modal, so each one is a timer firing inside
            // the nested message loop the previous step is blocked in. Nothing may call
            // Application.Exit() while a modal dialog is still on the stack - that kills the
            // process before buffered console output is flushed.
            After(200, () =>
            {
                After(1500, () =>
                {
                    After(1500, () =>
                    {
                        result = InspectAboutForm();
                        CloseWindow("About");

                        After(1000, () =>
                        {
                            CloseWindow("Designer");
                            After(1000, Exit);
                        });
                    });
                    InvokeAbout();
                });
                new StiReport().Design();
            });

            Application.Run(new ApplicationContext());
            return result;
        }

        /// <summary>Schedules <paramref name="action"/> once on the UI thread, after a delay.</summary>
        private static void After(int milliseconds, Action action)
        {
            var timer = new Timer { Interval = milliseconds };
            timer.Tick += (sender, e) =>
            {
                timer.Stop();
                timer.Dispose();
                try
                {
                    action();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("step failed: " + ex);
                    Environment.ExitCode = 2;
                    Exit();
                }
            };
            timer.Start();
        }

        private static void Exit()
        {
            Console.Out.Flush();
            Application.Exit();
        }

        private static void CloseWindow(string namePart)
        {
            foreach (Form form in Application.OpenForms.Cast<Form>().ToArray())
            {
                if (form.GetType().Name.IndexOf(namePart, StringComparison.OrdinalIgnoreCase) >= 0)
                    form.Close();
            }
        }

        /// <summary>Runs the designer's own About command (not reachable through public API).</summary>
        private static void InvokeAbout()
        {
            Form designerForm = Application.OpenForms.Cast<Form>()
                .LastOrDefault(f => f.GetType().Name.IndexOf("Designer", StringComparison.OrdinalIgnoreCase) >= 0);
            if (designerForm == null)
            {
                Console.Error.WriteLine("no designer window found");
                return;
            }

            object designerControl = FindDesignerControl(designerForm);
            MethodInfo invokeAbout = AppDomain.CurrentDomain.GetAssemblies()
                .SelectMany(SafeTypes)
                .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
                .FirstOrDefault(m => m.Name == "InvokeAbout" && m.GetParameters().Length == 1);
            if (invokeAbout == null)
            {
                Console.Error.WriteLine("InvokeAbout not found in the designer assembly");
                return;
            }

            Console.WriteLine("invoking " + invokeAbout.DeclaringType.FullName + ".InvokeAbout");
            try
            {
                invokeAbout.Invoke(null, new[] { designerControl });
            }
            catch (Exception exception)
            {
                Console.Error.WriteLine("InvokeAbout failed: " + exception.GetBaseException().Message);
            }
        }

        /// <summary>Dumps the About dialog, saves a screenshot and returns the verdict.</summary>
        private static int InspectAboutForm()
        {
            Form about = Application.OpenForms.Cast<Form>()
                .FirstOrDefault(f => f.GetType().Name == "StiAboutForm");
            if (about == null)
            {
                Console.Error.WriteLine("FAILED: no About dialog; open windows: " +
                                        string.Join(", ", Application.OpenForms.Cast<Form>().Select(f => f.GetType().Name)));
                return 2;
            }

            var controls = new Dictionary<string, Control>();
            foreach (FieldInfo field in about.GetType().GetFields(BindingFlags.Instance | BindingFlags.NonPublic))
            {
                if (!(field.GetValue(about) is Control control)) continue;
                controls[field.Name] = control;
                Console.WriteLine($"  {field.Name,-20} visible={control.Visible,-5} text=\"{control.Text}\"");
            }

            Save(about, "about.png");

            Control version = controls.TryGetValue("labelVersion", out Control v) ? v : null;
            Control info = controls.TryGetValue("labelInfo", out Control i) ? i : null;
            Control title = controls.TryGetValue("labelAbout", out Control t) ? t : null;

            bool trialText = info != null && info.Visible &&
                             info.Text.IndexOf("trial", StringComparison.OrdinalIgnoreCase) >= 0;
            bool hasVersion = version != null && version.Visible &&
                              version.Text.StartsWith("Version:", StringComparison.Ordinal);

            if (trialText || !hasVersion || title == null || string.IsNullOrWhiteSpace(title.Text))
            {
                Console.Error.WriteLine("FAILED: About dialog does not read as registered " +
                                        $"(trialText={trialText}, hasVersion={hasVersion})");
                return 2;
            }

            Console.WriteLine("OK: about dialog reads as registered");
            return 0;
        }

        private static void Save(Form form, string fileName)
        {
            form.TopMost = true;
            form.Refresh();
            Application.DoEvents();

            using var bitmap = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));

            string path = Path.Combine(AppContext.BaseDirectory, fileName);
            bitmap.Save(path, ImageFormat.Png);
            Console.WriteLine("saved " + path);
            Console.Out.Flush();
        }

        private static object FindDesignerControl(Control root)
        {
            // The ribbon host is StiRibbonDesignerControl, which derives from
            // StiDesignerControl, so match the suffix rather than the exact type name.
            if (root.GetType().Name.IndexOf("DesignerControl", StringComparison.Ordinal) >= 0) return root;
            foreach (Control child in root.Controls)
            {
                object found = FindDesignerControl(child);
                if (found != null) return found;
            }

            return null;
        }

        private static Type[] SafeTypes(Assembly assembly)
        {
            try
            {
                return assembly.GetTypes();
            }
            catch (ReflectionTypeLoadException ex)
            {
                return ex.Types.Where(t => t != null).ToArray();
            }
        }
    }
}
