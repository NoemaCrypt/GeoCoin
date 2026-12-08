using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace GeoCoin.Setup
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--self-test")
            {
                try { Installation.SelfTest(); return 0; }
                catch (Exception error) { Console.Error.WriteLine(error); return 1; }
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (var form = new SetupWindow())
            {
                if (Installation.IsElevated() && args.Length == 2 && args[0] == "--elevated-install" &&
                    (args[1] == "desktop" || args[1] == "start-only"))
                {
                    form.Shown += async (_, __) => await form.Install(args[1] == "desktop");
                }
                Application.Run(form);
            }
            return 0;
        }
    }

    internal sealed class SetupWindow : Form
    {
        private static readonly Color Canvas = Color.FromArgb(14, 17, 22);
        private static readonly Color Surface = Color.FromArgb(29, 34, 41);
        private static readonly Color Gold = Color.FromArgb(229, 187, 102);
        private static readonly Color Ink = Color.FromArgb(252, 244, 227);
        private static readonly Color Muted = Color.FromArgb(189, 196, 206);
        private readonly CheckBox desktop;
        private readonly Label status;
        private readonly Button install;
        private readonly Button close;
        private readonly ProgressBar progress;
        private bool busy;
        private bool installed;

        internal SetupWindow()
        {
            Text = "GeoCoin Core Setup";
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(592, 355);
            MinimumSize = new Size(580, 394);
            AutoScaleMode = AutoScaleMode.Dpi;
            BackColor = Canvas;
            ForeColor = Ink;
            Font = new Font("Segoe UI", 10f);
            MaximizeBox = false;
            FormBorderStyle = FormBorderStyle.FixedDialog;

            var frame = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(23, 16, 23, 16), ColumnCount = 1, RowCount = 7 };
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 90));
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 24));
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
            frame.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 21));
            frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
            Controls.Add(frame);

            var heading = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = Padding.Empty };
            heading.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 78));
            heading.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            var logo = new PictureBox { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Zoom, Margin = new Padding(0, 4, 10, 8), TabStop = false };
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("GeoCoin.Logo.png"))
            using (var image = Image.FromStream(stream)) logo.Image = new Bitmap(image);
            logo.Disposed += (_, __) => logo.Image.Dispose();
            heading.Controls.Add(logo, 0, 0);
            var version = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
            heading.Controls.Add(new Label { Text = "GeoCoin Core\nWindows Setup  /  " + version, Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft, Font = new Font("Segoe UI", 16, FontStyle.Bold), ForeColor = Gold,
                UseMnemonic = false, Margin = Padding.Empty }, 1, 0);
            frame.Controls.Add(heading, 0, 0);
            frame.Controls.Add(new Label { Text = "Install location", Dock = DockStyle.Fill, ForeColor = Muted,
                TextAlign = ContentAlignment.MiddleLeft, Margin = Padding.Empty }, 0, 1);
            var location = new TextBox { ReadOnly = true, Text = Installation.Destination, AccessibleName = "Install location",
                BackColor = Surface, ForeColor = Ink, Dock = DockStyle.Fill, Margin = new Padding(0, 2, 0, 6), BorderStyle = BorderStyle.FixedSingle };
            frame.Controls.Add(location, 0, 2);
            desktop = new CheckBox { Text = "Create a desktop shortcut", Checked = true, Dock = DockStyle.Fill, Margin = Padding.Empty };
            frame.Controls.Add(desktop, 0, 3);
            status = new Label { ForeColor = Muted, Dock = DockStyle.Fill, AutoEllipsis = true, Margin = Padding.Empty, UseMnemonic = false,
                Text = "Ready to install" };
            frame.Controls.Add(status, 0, 4);
            progress = new ProgressBar { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 8), AccessibleName = "Installation progress" };
            frame.Controls.Add(progress, 0, 5);

            var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, WrapContents = false, Margin = Padding.Empty };
            install = MakeButton("Install", Gold, Canvas);
            close = MakeButton("Cancel", Surface, Ink);
            buttons.Controls.Add(install);
            buttons.Controls.Add(close);
            frame.Controls.Add(buttons, 0, 6);
            AcceptButton = install;
            CancelButton = close;
            install.Click += async (_, __) => await Install(desktop.Checked);
            close.Click += (_, __) => Close();
            FormClosing += (_, e) => { if (busy) e.Cancel = true; };
        }

        private static Button MakeButton(string text, Color background, Color foreground)
        {
            var button = new Button { Text = text, AutoSize = true, MinimumSize = new Size(112, 37),
                FlatStyle = FlatStyle.Flat, BackColor = background, ForeColor = foreground, Margin = new Padding(8, 8, 0, 0),
                UseVisualStyleBackColor = false };
            button.FlatAppearance.BorderColor = Gold;
            return button;
        }

        internal async Task Install(bool createDesktopShortcut)
        {
            if (busy || installed) return;
            if (!Installation.IsElevated())
            {
                try
                {
                    using (Process.Start(new ProcessStartInfo(Application.ExecutablePath,
                        "--elevated-install " + (createDesktopShortcut ? "desktop" : "start-only"))
                        { Verb = "runas", UseShellExecute = true })) { }
                    Close();
                }
                catch (Win32Exception error) when (error.NativeErrorCode == 1223) { status.Text = "Installation cancelled."; }
                catch (Exception error) { ShowError(error); }
                return;
            }

            busy = true;
            install.Enabled = close.Enabled = desktop.Enabled = false;
            status.Text = "Installing GeoCoin Core...";
            progress.Value = 0;
            var updates = new Progress<int>(value => { if (busy) progress.Value = value; });
            var completed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var thread = new Thread(() =>
            {
                try { Installation.Install(createDesktopShortcut, updates); completed.SetResult(true); }
                catch (Exception error) { completed.SetException(error); }
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            try
            {
                await completed.Task;
                installed = true;
                progress.Value = 100;
                status.Text = "GeoCoin Core installed successfully.";
                close.Text = "Finish";
                AcceptButton = close;
                close.Select();
            }
            catch (Exception error) { ShowError(error); }
            finally
            {
                busy = false;
                close.Enabled = true;
                install.Enabled = desktop.Enabled = !installed;
            }
        }

        private void ShowError(Exception error)
        {
            status.Text = "Installation failed.";
            MessageBox.Show(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
