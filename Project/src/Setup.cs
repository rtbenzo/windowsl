using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

namespace WindowsLSetup
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm());
        }

        internal static string DestDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WindowsL");
        }

        internal static string DestExe()
        {
            return Path.Combine(DestDir(), "WindowsL.exe");
        }

        internal static string ShortcutPath()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                "WindowsL.lnk");
        }

        static void WritePayload(string dest)
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream source = asm.GetManifestResourceStream("WindowsL.exe"))
            {
                if (source == null)
                    throw new FileNotFoundException("This setup program does not contain WindowsL.exe.");
                using (FileStream output = File.Create(dest))
                    source.CopyTo(output);
            }
        }

        internal static void Install(IWin32Window owner)
        {
            string destDir = DestDir();
            string dest = DestExe();
            try
            {
                Directory.CreateDirectory(destDir);
                WritePayload(dest);
                CreateShortcut(ShortcutPath(), dest, destDir);
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, ex.Message, "WindowsL Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            DialogResult run = MessageBox.Show(owner,
                "WindowsL is installed.\r\n\r\n" + dest + "\r\n\r\nA Start Menu shortcut named WindowsL was created.\r\n\r\nOpen WindowsL now?",
                "WindowsL Setup",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (run == DialogResult.Yes)
                Process.Start(dest);
        }

        internal static void Uninstall(IWin32Window owner)
        {
            string dest = DestExe();
            string shortcut = ShortcutPath();
            if (!File.Exists(dest) && !File.Exists(shortcut))
            {
                MessageBox.Show(owner, "WindowsL is not installed for this user.", "WindowsL Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (MessageBox.Show(owner, "Remove WindowsL and its Start Menu shortcut?", "WindowsL Setup", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;
            try
            {
                if (File.Exists(shortcut)) File.Delete(shortcut);
                if (File.Exists(dest)) File.Delete(dest);
                string dir = DestDir();
                if (Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0)
                    Directory.Delete(dir);
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, ex.Message, "WindowsL Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            MessageBox.Show(owner, "WindowsL was removed.", "WindowsL Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        static void CreateShortcut(string lnkPath, string target, string workDir)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(shellType);
            object link = shell.GetType().InvokeMember(
                "CreateShortcut",
                BindingFlags.InvokeMethod,
                null,
                shell,
                new object[] { lnkPath });
            link.GetType().InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { target });
            link.GetType().InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, link, new object[] { workDir });
            link.GetType().InvokeMember("Description", BindingFlags.SetProperty, null, link, new object[] { "WindowsL startup manager" });
            link.GetType().InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
        }
    }

    sealed class SetupForm : Form
    {
        public SetupForm()
        {
            Text = "WindowsL Setup";
            Font = new Font("Segoe UI", 9f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(520, 250);

            Label body = new Label();
            body.SetBounds(16, 16, 488, 120);
            body.Text =
                "Install WindowsL for this user.\r\n\r\n" +
                "Copies WindowsL.exe to:\r\n" +
                Program.DestDir() +
                "\r\n\r\nCreates a Start Menu shortcut named WindowsL.";

            Button install = new Button();
            install.Text = "Install";
            install.SetBounds(16, 200, 110, 32);
            install.Click += delegate { Program.Install(this); };

            Button remove = new Button();
            remove.Text = "Uninstall";
            remove.SetBounds(136, 200, 110, 32);
            remove.Click += delegate { Program.Uninstall(this); };

            Button close = new Button();
            close.Text = "Close";
            close.SetBounds(256, 200, 110, 32);
            close.Click += delegate { Close(); };

            AcceptButton = install;
            CancelButton = close;
            Controls.Add(body);
            Controls.Add(install);
            Controls.Add(remove);
            Controls.Add(close);
        }
    }
}
