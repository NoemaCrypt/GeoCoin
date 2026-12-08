using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

namespace GeoCoin.Setup
{
    internal static class Installation
    {
        private const string Marker = ".geocoin-setup-files";
        internal const string Executable = @"bin\geocoin-core.exe";
        internal static string Destination => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GeoCoin", "Core");

        internal static bool IsElevated()
        {
            using (var identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        internal static void Install(bool desktop, IProgress<int> progress)
        {
            if (!IsElevated()) throw new UnauthorizedAccessException("Administrator approval is required.");
            var links = new List<string> { ShortcutPath(Environment.SpecialFolder.CommonPrograms) };
            if (desktop) links.Add(ShortcutPath(Environment.SpecialFolder.CommonDesktopDirectory));
            using (var mutex = new Mutex(false, @"Global\GeoCoinCoreSetup"))
            {
                bool acquired;
                try { acquired = mutex.WaitOne(0); }
                catch (AbandonedMutexException) { acquired = true; }
                if (!acquired) throw new IOException("Another GeoCoin installation is running.");
                try { InstallTo(Destination, links, progress); }
                finally { mutex.ReleaseMutex(); }
            }
        }

        private static string ShortcutPath(Environment.SpecialFolder folder)
        {
            var directory = Environment.GetFolderPath(folder);
            if (!Directory.Exists(directory)) throw new IOException("Windows shortcut folder is unavailable.");
            RejectReparsePoint(directory);
            return Path.Combine(directory, "GeoCoin Core.lnk");
        }

        internal static void InstallTo(string destination, IReadOnlyList<string> links, IProgress<int> progress)
        {
            var parent = Path.GetDirectoryName(destination);
            Directory.CreateDirectory(parent);
            RejectReparsePoint(parent);
            var exists = Directory.Exists(destination);
            if (exists) CheckPreviousInstall(destination);

            var operation = Guid.NewGuid().ToString("N");
            var stage = Path.Combine(parent, ".setup-" + operation);
            var backup = Path.Combine(parent, ".previous-" + operation);
            var core = Path.Combine(destination, Executable);
            var originals = new Dictionary<string, byte[]>();
            var written = new List<string>();
            bool moved = false;
            try
            {
                Directory.CreateDirectory(stage);
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("GeoCoin.Portable.zip"))
                    Extract(stream ?? throw new InvalidDataException("The installer payload is missing."), stage, progress);
                foreach (var link in links)
                {
                    if (!File.Exists(link)) { originals.Add(link, null); continue; }
                    RejectReparsePoint(link);
                    if (!string.Equals(Shortcut(link, null), core, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("A shortcut with this name belongs to another installation: " + link);
                    originals.Add(link, File.ReadAllBytes(link));
                }

                if (exists) Directory.Move(destination, backup);
                Directory.Move(stage, destination);
                moved = true;
                foreach (var link in links)
                {
                    written.Add(link);
                    Shortcut(link, core);
                }
            }
            catch
            {
                foreach (var link in written)
                {
                    if (originals[link] == null) File.Delete(link);
                    else File.WriteAllBytes(link, originals[link]);
                }
                if (moved) Directory.Move(destination, stage);
                if (Directory.Exists(backup)) Directory.Move(backup, destination);
                throw;
            }
            finally
            {
                DeleteStagingTree(stage);
            }
            DeleteStagingTree(backup);
            progress?.Report(100);
        }

        private static void DeleteStagingTree(string path)
        {
            if (!Directory.Exists(path)) return;
            // Cleanup must not turn a successfully installed update into a failed one.
            try { Directory.Delete(path, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        private static void RejectReparsePoint(string path)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Setup does not follow directory junctions or links: " + path);
        }

        private static void CheckPreviousInstall(string directory)
        {
            RejectReparsePoint(directory);
            var marker = Path.Combine(directory, Marker);
            if (!File.Exists(marker))
                throw new IOException("The destination contains an installation not managed by this setup.");
            RejectReparsePoint(marker);
            var expected = new HashSet<string>(File.ReadAllLines(marker), StringComparer.OrdinalIgnoreCase) { Marker };
            var pending = new Stack<string>();
            pending.Push(directory);
            while (pending.Count != 0)
            {
                foreach (var path in Directory.EnumerateFileSystemEntries(pending.Pop()))
                {
                    RejectReparsePoint(path);
                    if (Directory.Exists(path)) pending.Push(path);
                    else if (!expected.Contains(path.Substring(directory.Length + 1)))
                        throw new IOException("The existing install contains extra files. Setup will not remove them: " + path);
                }
            }
        }

        internal static void Extract(Stream stream, string stage, IProgress<int> progress)
        {
            using (var archive = new ZipArchive(stream, ZipArchiveMode.Read, true))
            {
                var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int count = 0;
                foreach (var entry in archive.Entries)
                {
                    var parts = entry.FullName.Split('/');
                    if (parts.Any(p => p.Length == 0 || p == "." || p == ".." ||
                        p.EndsWith(".", StringComparison.Ordinal) || p.EndsWith(" ", StringComparison.Ordinal) ||
                        p.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
                        throw new InvalidDataException("Invalid path in installer payload: " + entry.FullName);
                    var relative = string.Join("\\", parts);
                    if (relative.Equals(Marker, StringComparison.OrdinalIgnoreCase) || !files.Add(relative))
                        throw new InvalidDataException("Duplicate or reserved path in installer payload.");
                    var target = Path.Combine(stage, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    using (var source = entry.Open())
                    using (var file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        source.CopyTo(file);
                    progress?.Report(++count * 90 / archive.Entries.Count);
                }
                foreach (var required in new[] { Executable, @"bin\geocoin-node.exe", @"bin\geocoin-gpu-miner.exe",
                             @"bin\geocoin-rpc-miner.exe", @"bin\qt.conf", @"config\activation-manifest.production.json" })
                    if (!files.Contains(required)) throw new InvalidDataException("Missing file in installer payload: " + required);
                File.WriteAllLines(Path.Combine(stage, Marker), files.OrderBy(name => name, StringComparer.Ordinal));
            }
        }

        internal static string Shortcut(string path, string target)
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
            try
            {
                dynamic shortcut = shell.CreateShortcut(path);
                try
                {
                    if (target == null) return (string)shortcut.TargetPath;
                    shortcut.TargetPath = target;
                    shortcut.WorkingDirectory = Path.GetDirectoryName(target);
                    shortcut.IconLocation = target + ",0";
                    shortcut.Description = "GeoCoin Core";
                    shortcut.Save();
                    return target;
                }
                finally { Marshal.FinalReleaseComObject(shortcut); }
            }
            finally { Marshal.FinalReleaseComObject(shell); }
        }

        internal static void SelfTest()
        {
            var root = Path.Combine(Path.GetTempPath(), "geocoin-setup-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                var destination = Path.Combine(root, "Program Files", "GeoCoin", "Core");
                var links = new[] { Path.Combine(root, "Start.lnk"), Path.Combine(root, "Desktop.lnk") };
                InstallTo(destination, links, null);
                InstallTo(destination, links, null);
                var core = Path.Combine(destination, Executable);
                if (!File.Exists(core) || links.Any(link => !File.Exists(link) || Shortcut(link, null) != core))
                    throw new InvalidOperationException("Installed files or shortcut targets are wrong.");
                var wallet = Path.Combine(destination, "wallet.dat");
                File.WriteAllText(wallet, "synthetic wallet fixture");
                try { InstallTo(destination, links, null); }
                catch (IOException)
                {
                    if (File.ReadAllText(wallet) != "synthetic wallet fixture" || !File.Exists(core)) throw;
                    return;
                }
                throw new InvalidOperationException("Setup accepted an installation containing unknown user data.");
            }
            finally { Directory.Delete(root, true); }
        }
    }
}
