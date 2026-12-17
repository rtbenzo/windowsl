using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace WindowsL
{
    enum Kind { Run, RunOnce, Policy, Folder, Task, Package, Legacy }
    enum ToggleKind { None, Approved, PackageState, Task }

    sealed class Detail
    {
        public string label;
        public string value;
        public Detail(string label, string value)
        {
            this.label = label;
            this.value = value;
        }
    }

    sealed class Item
    {
        public Kind kind = Kind.Run;
        public ToggleKind toggle = ToggleKind.None;
        public string name = "";
        public string publisher = "";
        public string location = "";
        public string command = "";
        public string exe = "";
        public string scope = "";
        public string toggleHint = "";
        public bool enabled = true;
        public bool canToggle;
        public bool startupTask;
        public bool atBoot;
        public bool missing;
        public bool expanded;
        public bool hasHive;
        public RegistryHive hive;
        public string valueName = "";
        public string approvedSub = "";
        public string runSubkey = "";
        public string taskFolder = "";
        public string taskName = "";
        public List<Detail> details = new List<Detail>();
    }

    sealed class LocationRow
    {
        public string title = "";
        public string path = "";
        public string purpose = "";
        public int count;
    }

    sealed class Snapshot
    {
        public List<Item> items = new List<Item>();
        public List<LocationRow> locations = new List<LocationRow>();
        public string summary = "";
        public string warning = "";
    }

    static class Startup
    {
        const string ApprovedRoot = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

        public static void ScanStartup(Snapshot snap)
        {
            List<string> warnings = new List<string>();
            ScanRunKey(snap, RegistryHive.CurrentUser,
                "User Run",
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                Kind.Run, "User", ApprovedRoot + @"\Run", true,
                "Starts a program when you sign in.", warnings);
            ScanRunKey(snap, RegistryHive.CurrentUser,
                "User RunOnce",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                Kind.RunOnce, "User", "", false,
                "Runs once at the next sign-in, then Windows removes it.", warnings);
            ScanRunKey(snap, RegistryHive.CurrentUser,
                "User policy Run",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                Kind.Policy, "User policy", ApprovedRoot + @"\Run", true,
                "Sign-in programs set by policy.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Machine Run",
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                Kind.Run, "Machine", ApprovedRoot + @"\Run", true,
                "Starts a program when anyone signs in.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Machine RunOnce",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                Kind.RunOnce, "Machine", "", false,
                "Runs once at the next sign-in for the machine, then Windows removes it.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Machine Run (32-bit)",
                @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                Kind.Run, "Machine (32-bit)", ApprovedRoot + @"\Run32", true,
                "32-bit programs that start when anyone signs in.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Machine RunOnce (32-bit)",
                @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                Kind.RunOnce, "Machine (32-bit)", "", false,
                "32-bit programs that run once at the next sign-in.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Machine policy Run",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                Kind.Policy, "Machine policy", ApprovedRoot + @"\Run", true,
                "Sign-in programs set by machine policy.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Legacy RunServices",
                @"Software\Microsoft\Windows\CurrentVersion\RunServices",
                Kind.Legacy, "Machine", "", false,
                "Legacy service start list.", warnings);
            ScanRunKey(snap, RegistryHive.LocalMachine,
                "Legacy RunServicesOnce",
                @"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
                Kind.Legacy, "Machine", "", false,
                "Legacy service start list that runs once.", warnings);

            AddValueLocation(snap, RegistryHive.CurrentUser, "User StartupApproved Run", ApprovedRoot + @"\Run",
                "Records whether user Run entries are enabled.", warnings);
            AddValueLocation(snap, RegistryHive.CurrentUser, "User StartupApproved Run32", ApprovedRoot + @"\Run32",
                "Records whether 32-bit user Run entries are enabled.", warnings);
            AddValueLocation(snap, RegistryHive.CurrentUser, "User StartupApproved StartupFolder", ApprovedRoot + @"\StartupFolder",
                "Records whether user Startup-folder shortcuts are enabled.", warnings);
            AddValueLocation(snap, RegistryHive.LocalMachine, "Machine StartupApproved Run", ApprovedRoot + @"\Run",
                "Records whether machine Run entries are enabled.", warnings);
            AddValueLocation(snap, RegistryHive.LocalMachine, "Machine StartupApproved Run32", ApprovedRoot + @"\Run32",
                "Records whether 32-bit machine Run entries are enabled.", warnings);
            AddValueLocation(snap, RegistryHive.LocalMachine, "Machine StartupApproved StartupFolder", ApprovedRoot + @"\StartupFolder",
                "Records whether common Startup-folder shortcuts are enabled.", warnings);

            ScanFolder(snap, "User Startup folder",
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                RegistryHive.CurrentUser, ApprovedRoot + @"\StartupFolder", "User",
                "Shortcuts and programs started from your Startup folder at sign-in.", warnings);
            ScanFolder(snap, "Common Startup folder",
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                RegistryHive.LocalMachine, ApprovedRoot + @"\StartupFolder", "Machine",
                "Shortcuts and programs started from the common Startup folder at sign-in.", warnings);

            ScanPackages(snap, warnings);
            ScanTasks(snap, warnings);
            Finish(snap, warnings);
        }

        public static int SetItemEnabled(Item item, bool enabled, out string error)
        {
            error = "";
            if (item == null || !item.canToggle)
            {
                error = (item != null && item.toggleHint.Length > 0) ? item.toggleHint : "This entry cannot be toggled.";
                return -1;
            }
            try
            {
                if (item.toggle == ToggleKind.Approved) return WriteApproved(item, enabled, out error);
                if (item.toggle == ToggleKind.PackageState) return WritePackageState(item, enabled, out error);
                if (item.toggle == ToggleKind.Task) return WriteTaskEnabled(item, enabled, out error);
                error = "This entry cannot be toggled.";
                return -1;
            }
            catch (Exception ex)
            {
                error = Unwrap(ex);
                return HResult(ex);
            }
        }

        public static int CreateStartupTask(string name, string exe, string args, bool atBoot, out string error)
        {
            error = "";
            if (name == null || name.Trim().Length == 0)
            {
                error = "Enter a task name.";
                return -1;
            }
            name = name.Trim();
            if (name.IndexOfAny(new char[] { '\\', '/', ':', '*', '?', '"', '<', '>', '|' }) >= 0)
            {
                error = "The task name has a character Windows does not allow.";
                return -1;
            }
            if (exe == null || exe.Trim().Length == 0 || !File.Exists(exe.Trim()))
            {
                error = "Choose a program that exists.";
                return -1;
            }
            exe = exe.Trim();
            if (args == null) args = "";

            List<string> warnings = new List<string>();
            object service = ConnectScheduler(warnings);
            if (service == null)
            {
                error = warnings.Count > 0 ? warnings[0] : "Task Scheduler is not available.";
                return -1;
            }
            try
            {
                object def = Invoke(service, "NewTask", new object[] { 0 });
                object info = GetProp(def, "RegistrationInfo");
                SetProp(info, "Description", "Created by WindowsL");
                object triggers = GetProp(def, "Triggers");
                Invoke(triggers, "Create", new object[] { atBoot ? 8 : 9 });
                object actions = GetProp(def, "Actions");
                object action = Invoke(actions, "Create", new object[] { 0 });
                SetProp(action, "Path", exe);
                SetProp(action, "Arguments", args);
                object folder = Invoke(service, "GetFolder", new object[] { "\\" });
                object missing = Type.Missing;
                if (atBoot)
                {
                    Invoke(folder, "RegisterTaskDefinition", new object[] { name, def, 6, "SYSTEM", missing, 5, missing });
                }
                else
                {
                    Invoke(folder, "RegisterTaskDefinition", new object[] { name, def, 6, missing, missing, 3, missing });
                }
                return 0;
            }
            catch (Exception ex)
            {
                error = Unwrap(ex);
                return HResult(ex);
            }
        }

        static void ScanRunKey(Snapshot snap, RegistryHive hive, string title, string path, Kind kind, string scope, string approvedSub, bool canToggle, string purpose, List<string> warnings)
        {
            LocationRow row = new LocationRow();
            row.title = title;
            row.path = HiveName(hive) + "\\" + path;
            row.purpose = purpose;
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                key = root.OpenSubKey(path, false);
                if (key == null)
                {
                    row.count = 0;
                    snap.locations.Add(row);
                    return;
                }
                string[] names = key.GetValueNames();
                int shown = 0;
                for (int i = 0; i < names.Length; i++)
                {
                    string valueName = names[i];
                    if (valueName == null || valueName.Length == 0) continue;
                    object raw = key.GetValue(valueName);
                    string command = raw == null ? "" : Convert.ToString(raw);
                    Item item = new Item();
                    item.kind = kind;
                    item.name = valueName;
                    item.command = command;
                    item.exe = ExtractExe(command);
                    item.scope = scope;
                    item.location = row.path;
                    item.hasHive = true;
                    item.hive = hive;
                    item.valueName = valueName;
                    item.runSubkey = path;
                    item.approvedSub = approvedSub == null ? "" : approvedSub;
                    item.publisher = PublisherOf(item.exe);
                    item.missing = item.exe.Length > 0 && !File.Exists(item.exe);
                    item.atBoot = kind == Kind.Legacy;
                    if (canToggle)
                    {
                        item.toggle = ToggleKind.Approved;
                        item.canToggle = true;
                        item.enabled = ApprovedEnabled(ReadApproved(hive, item.approvedSub, valueName));
                        item.toggleHint = "Writes StartupApproved so Windows skips this entry when it is off.";
                    }
                    else
                    {
                        item.toggle = ToggleKind.None;
                        item.canToggle = false;
                        item.enabled = true;
                        item.toggleHint = "This entry is listed only. WindowsL does not enable or disable it.";
                    }
                    FillDetails(item);
                    snap.items.Add(item);
                    shown++;
                }
                row.count = shown;
            }
            catch (Exception ex)
            {
                warnings.Add(row.path + ": " + Unwrap(ex));
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
            if (!ContainsLocation(snap, row.path)) snap.locations.Add(row);
        }

        static void AddValueLocation(Snapshot snap, RegistryHive hive, string title, string path, string purpose, List<string> warnings)
        {
            LocationRow row = new LocationRow();
            row.title = title;
            row.path = HiveName(hive) + "\\" + path;
            row.purpose = purpose;
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                key = root.OpenSubKey(path, false);
                row.count = key == null ? 0 : key.GetValueNames().Length;
            }
            catch (Exception ex)
            {
                warnings.Add(row.path + ": " + Unwrap(ex));
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
            snap.locations.Add(row);
        }

        static void ScanFolder(Snapshot snap, string title, string folder, RegistryHive hive, string approvedSub, string scope, string purpose, List<string> warnings)
        {
            LocationRow row = new LocationRow();
            row.title = title;
            row.path = folder == null ? "" : folder;
            row.purpose = purpose;
            if (folder == null || folder.Length == 0 || !Directory.Exists(folder))
            {
                row.count = 0;
                snap.locations.Add(row);
                return;
            }
            try
            {
                string[] files = Directory.GetFiles(folder);
                int count = 0;
                for (int i = 0; i < files.Length; i++)
                {
                    string file = files[i];
                    string name = Path.GetFileName(file);
                    if (string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    count++;
                    Item item = new Item();
                    item.kind = Kind.Folder;
                    item.name = name;
                    item.scope = scope;
                    item.location = folder;
                    item.hasHive = true;
                    item.hive = hive;
                    item.valueName = name;
                    item.approvedSub = approvedSub;
                    item.toggle = ToggleKind.Approved;
                    item.canToggle = true;
                    item.toggleHint = "Writes StartupApproved\\StartupFolder for this Startup item.";
                    if (string.Equals(Path.GetExtension(file), ".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        string linkArgs;
                        string target = ResolveLink(file, out linkArgs);
                        item.exe = target == null ? "" : target;
                        item.command = item.exe;
                        if (linkArgs != null && linkArgs.Length > 0) item.command = item.exe + " " + linkArgs;
                    }
                    else
                    {
                        item.command = file;
                        item.exe = file;
                    }
                    item.publisher = PublisherOf(item.exe);
                    item.missing = item.exe.Length > 0 && !File.Exists(item.exe);
                    item.enabled = ApprovedEnabled(ReadApproved(hive, approvedSub, name));
                    FillDetails(item);
                    snap.items.Add(item);
                }
                row.count = count;
            }
            catch (Exception ex)
            {
                warnings.Add(folder + ": " + Unwrap(ex));
            }
            snap.locations.Add(row);
        }

        static void ScanPackages(Snapshot snap, List<string> warnings)
        {
            string rootPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
            LocationRow row = new LocationRow();
            row.title = "Packaged startup tasks";
            row.path = @"HKCU\" + rootPath + @"\*\StartupTasks";
            row.purpose = "Startup tasks registered by packaged apps.";
            int count = 0;
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
                key = root.OpenSubKey(rootPath, false);
                if (key != null)
                {
                    string[] packages = key.GetSubKeyNames();
                    for (int i = 0; i < packages.Length; i++)
                    {
                        RegistryKey packageKey = null;
                        RegistryKey tasks = null;
                        try
                        {
                            packageKey = key.OpenSubKey(packages[i], false);
                            if (packageKey == null) continue;
                            tasks = packageKey.OpenSubKey("StartupTasks", false);
                            if (tasks == null) continue;
                            string[] ids = tasks.GetSubKeyNames();
                            for (int j = 0; j < ids.Length; j++)
                            {
                                RegistryKey taskKey = null;
                                try
                                {
                                    taskKey = tasks.OpenSubKey(ids[j], false);
                                    if (taskKey == null) continue;
                                    object stateObj = taskKey.GetValue("State");
                                    int state = stateObj is int ? (int)stateObj : 2;
                                    Item item = new Item();
                                    item.kind = Kind.Package;
                                    item.toggle = ToggleKind.PackageState;
                                    item.startupTask = true;
                                    item.name = ids[j];
                                    item.publisher = packages[i];
                                    item.scope = "User package";
                                    item.runSubkey = rootPath + "\\" + packages[i] + "\\StartupTasks\\" + ids[j];
                                    item.location = "HKCU\\" + item.runSubkey;
                                    item.valueName = "State";
                                    item.hasHive = true;
                                    item.hive = RegistryHive.CurrentUser;
                                    item.command = packages[i];
                                    item.enabled = state == 2 || state == 4;
                                    item.canToggle = state != 3 && state != 4;
                                    item.toggleHint = item.canToggle
                                        ? "Sets the packaged StartupTasks State value (2 on, 1 off)."
                                        : "Policy controls this packaged startup task.";
                                    FillDetails(item);
                                    item.details.Add(new Detail("Package state", state.ToString()));
                                    snap.items.Add(item);
                                    count++;
                                }
                                finally
                                {
                                    if (taskKey != null) taskKey.Dispose();
                                }
                            }
                        }
                        finally
                        {
                            if (tasks != null) tasks.Dispose();
                            if (packageKey != null) packageKey.Dispose();
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add("Packaged startup tasks: " + Unwrap(ex));
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
            row.count = count;
            snap.locations.Add(row);
        }

        static void ScanTasks(Snapshot snap, List<string> warnings)
        {
            LocationRow row = new LocationRow();
            row.title = "Task Scheduler";
            row.path = "ITaskService logon and boot triggers";
            row.purpose = "Scheduled tasks that run at sign-in or at boot.";
            int before = snap.items.Count;
            object service = ConnectScheduler(warnings);
            if (service != null)
            {
                try
                {
                    object root = Invoke(service, "GetFolder", new object[] { "\\" });
                    WalkTasks(root, snap, warnings, 0);
                }
                catch (Exception ex)
                {
                    warnings.Add("Task Scheduler: " + Unwrap(ex));
                }
            }
            row.count = snap.items.Count - before;
            snap.locations.Add(row);
        }

        static void WalkTasks(object folder, Snapshot snap, List<string> warnings, int depth)
        {
            if (folder == null || depth > 16) return;
            string folderPath = "";
            try { folderPath = Convert.ToString(GetProp(folder, "Path")); }
            catch { folderPath = ""; }
            if (folderPath == null) folderPath = "";
            try
            {
                object tasks = Invoke(folder, "GetTasks", new object[] { 1 });
                int count = CountOf(tasks);
                for (int i = 1; i <= count; i++)
                {
                    try
                    {
                        AddTaskIfStartup(GetItem(tasks, i), folderPath, snap);
                    }
                    catch (Exception ex)
                    {
                        warnings.Add("Task " + folderPath + " #" + i + ": " + Unwrap(ex));
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add("Tasks in " + folderPath + ": " + Unwrap(ex));
            }
            try
            {
                object folders = Invoke(folder, "GetFolders", new object[] { 0 });
                int count = CountOf(folders);
                for (int i = 1; i <= count; i++)
                {
                    try
                    {
                        WalkTasks(GetItem(folders, i), snap, warnings, depth + 1);
                    }
                    catch (Exception ex)
                    {
                        warnings.Add("Folder " + folderPath + " #" + i + ": " + Unwrap(ex));
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add("Subfolders of " + folderPath + ": " + Unwrap(ex));
            }
        }

        static void AddTaskIfStartup(object task, string folderPath, Snapshot snap)
        {
            object def = GetProp(task, "Definition");
            object triggers = GetProp(def, "Triggers");
            int triggerCount = CountOf(triggers);
            bool logon = false;
            bool boot = false;
            for (int i = 1; i <= triggerCount; i++)
            {
                object trig = GetItem(triggers, i);
                object typeObj = GetProp(trig, "Type");
                if (typeObj == null) continue;
                int type = Convert.ToInt32(typeObj);
                if (type == 8) boot = true;
                if (type == 9) logon = true;
            }
            if (!logon && !boot) return;

            string exe = "";
            string args = "";
            object actions = GetProp(def, "Actions");
            int actionCount = CountOf(actions);
            for (int i = 1; i <= actionCount; i++)
            {
                try
                {
                    object act = GetItem(actions, i);
                    object typeObj = GetProp(act, "Type");
                    if (typeObj == null || Convert.ToInt32(typeObj) != 0) continue;
                    exe = Convert.ToString(GetProp(act, "Path"));
                    object argObj = null;
                    try { argObj = GetProp(act, "Arguments"); }
                    catch { argObj = null; }
                    args = argObj == null ? "" : Convert.ToString(argObj);
                    break;
                }
                catch
                {
                }
            }

            Item item = new Item();
            item.kind = Kind.Task;
            item.toggle = ToggleKind.Task;
            item.canToggle = true;
            item.startupTask = true;
            item.atBoot = boot;
            item.enabled = AsBool(GetProp(task, "Enabled"));
            item.name = Convert.ToString(GetProp(task, "Name"));
            if (item.name == null) item.name = "";
            item.taskName = item.name;
            item.taskFolder = folderPath;
            if (boot && logon) item.scope = "Boot and logon task";
            else if (boot) item.scope = "Boot task";
            else item.scope = "Logon task";
            item.location = Convert.ToString(GetProp(task, "Path"));
            if (item.location == null) item.location = folderPath;
            item.exe = exe == null ? "" : Environment.ExpandEnvironmentVariables(exe);
            item.command = item.exe;
            if (args != null && args.Length > 0) item.command = item.exe + " " + args;
            item.publisher = PublisherOf(item.exe);
            item.missing = item.exe.Length > 0 && !File.Exists(item.exe);
            item.toggleHint = "Enables or disables this scheduled task.";
            FillDetails(item);
            snap.items.Add(item);
        }

        static int WriteApproved(Item item, bool enabled, out string error)
        {
            error = "";
            byte[] existing = ReadApproved(item.hive, item.approvedSub, item.valueName);
            byte previous = (existing != null && existing.Length > 0) ? existing[0] : (byte)2;
            byte[] data = new byte[12];
            if (enabled)
            {
                data[0] = (previous == 6 || previous == 7) ? (byte)6 : (byte)2;
            }
            else
            {
                data[0] = 3;
                byte[] fileTime = BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc());
                Buffer.BlockCopy(fileTime, 0, data, 4, 8);
            }
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(item.hive, RegistryView.Registry64);
                key = root.CreateSubKey(item.approvedSub);
                if (key == null)
                {
                    error = "Could not open " + item.approvedSub;
                    return -1;
                }
                key.SetValue(item.valueName, data, RegistryValueKind.Binary);
                item.enabled = enabled;
                return 0;
            }
            catch (Exception ex)
            {
                error = Unwrap(ex);
                return HResult(ex);
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
        }

        static int WritePackageState(Item item, bool enabled, out string error)
        {
            error = "";
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(item.hive, RegistryView.Registry64);
                key = root.OpenSubKey(item.runSubkey, true);
                if (key == null)
                {
                    error = "Could not open " + item.location;
                    return -1;
                }
                key.SetValue("State", enabled ? 2 : 1, RegistryValueKind.DWord);
                item.enabled = enabled;
                return 0;
            }
            catch (Exception ex)
            {
                error = Unwrap(ex);
                return HResult(ex);
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
        }

        static int WriteTaskEnabled(Item item, bool enabled, out string error)
        {
            error = "";
            List<string> warnings = new List<string>();
            object service = ConnectScheduler(warnings);
            if (service == null)
            {
                error = warnings.Count > 0 ? warnings[0] : "Task Scheduler is not available.";
                return -1;
            }
            try
            {
                string folderPath = item.taskFolder == null || item.taskFolder.Length == 0 ? "\\" : item.taskFolder;
                object folder = Invoke(service, "GetFolder", new object[] { folderPath });
                object task = Invoke(folder, "GetTask", new object[] { item.taskName });
                SetProp(task, "Enabled", enabled);
                item.enabled = enabled;
                return 0;
            }
            catch (Exception ex)
            {
                error = Unwrap(ex);
                return HResult(ex);
            }
        }

        static byte[] ReadApproved(RegistryHive hive, string sub, string valueName)
        {
            if (sub == null || sub.Length == 0 || valueName == null || valueName.Length == 0) return null;
            RegistryKey root = null;
            RegistryKey key = null;
            try
            {
                root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                key = root.OpenSubKey(sub, false);
                if (key == null) return null;
                object value = key.GetValue(valueName);
                return value as byte[];
            }
            catch
            {
                return null;
            }
            finally
            {
                if (key != null) key.Dispose();
                if (root != null) root.Dispose();
            }
        }

        static bool ApprovedEnabled(byte[] data)
        {
            if (data == null || data.Length == 0) return true;
            return (data[0] & 1) == 0;
        }

        static void FillDetails(Item item)
        {
            item.details.Clear();
            AddDetail(item, "Name", item.name);
            AddDetail(item, "Kind", item.kind.ToString());
            AddDetail(item, "Scope", item.scope);
            AddDetail(item, "State", item.enabled ? "On" : "Off");
            AddDetail(item, "Publisher", item.publisher);
            AddDetail(item, "Location", item.location);
            AddDetail(item, "Command", item.command);
            AddDetail(item, "Executable", item.exe);
            string fileState = item.exe.Length == 0 ? "No file path" : (item.missing ? "Missing" : "Present");
            AddDetail(item, "File", fileState);
            AddDetail(item, "Toggle", item.toggleHint);
        }

        static void AddDetail(Item item, string label, string value)
        {
            item.details.Add(new Detail(label, value == null ? "" : value));
        }

        static void Finish(Snapshot snap, List<string> warnings)
        {
            int on = 0;
            int off = 0;
            int missing = 0;
            for (int i = 0; i < snap.items.Count; i++)
            {
                if (snap.items[i].enabled) on++;
                else off++;
                if (snap.items[i].missing) missing++;
            }
            snap.summary = string.Format(
                "{0} startup entries. {1} on, {2} off, {3} with a missing file. {4} locations checked.",
                snap.items.Count, on, off, missing, snap.locations.Count);
            snap.warning = JoinWarnings(warnings);
        }

        static string JoinWarnings(List<string> warnings)
        {
            if (warnings.Count == 0) return "";
            StringBuilder builder = new StringBuilder();
            int n = warnings.Count < 3 ? warnings.Count : 3;
            for (int i = 0; i < n; i++)
            {
                if (i > 0) builder.Append(" | ");
                builder.Append(warnings[i]);
            }
            if (warnings.Count > n) builder.Append(string.Format(" | +{0} more", warnings.Count - n));
            return builder.ToString();
        }

        static bool ContainsLocation(Snapshot snap, string path)
        {
            for (int i = 0; i < snap.locations.Count; i++)
            {
                if (snap.locations[i].path == path) return true;
            }
            return false;
        }

        static string HiveName(RegistryHive hive)
        {
            if (hive == RegistryHive.CurrentUser) return "HKCU";
            if (hive == RegistryHive.LocalMachine) return "HKLM";
            return hive.ToString();
        }

        static string ExtractExe(string command)
        {
            if (command == null) return "";
            string text = Environment.ExpandEnvironmentVariables(command).Trim();
            if (text.Length == 0) return "";
            if (text[0] == '"')
            {
                int end = text.IndexOf('"', 1);
                if (end > 1) return text.Substring(1, end - 1);
            }
            if (File.Exists(text)) return text;
            for (int i = text.Length - 1; i > 0; i--)
            {
                if (text[i] == ' ' && File.Exists(text.Substring(0, i))) return text.Substring(0, i);
            }
            int space = text.IndexOf(' ');
            if (space > 0) return text.Substring(0, space);
            return text;
        }

        static string PublisherOf(string exe)
        {
            try
            {
                if (exe == null || exe.Length == 0 || !File.Exists(exe)) return "";
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(exe);
                if (info == null || info.CompanyName == null) return "";
                return info.CompanyName;
            }
            catch
            {
                return "";
            }
        }

        static string ResolveLink(string lnk, out string args)
        {
            args = "";
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                object shell = Activator.CreateInstance(shellType);
                object shortcut = Invoke(shell, "CreateShortcut", new object[] { lnk });
                object target = GetProp(shortcut, "TargetPath");
                object arguments = GetProp(shortcut, "Arguments");
                args = arguments == null ? "" : Convert.ToString(arguments);
                return target == null ? "" : Convert.ToString(target);
            }
            catch
            {
                return "";
            }
        }

        static object ConnectScheduler(List<string> warnings)
        {
            try
            {
                Type scheduleType = Type.GetTypeFromProgID("Schedule.Service");
                if (scheduleType == null)
                {
                    warnings.Add("Task Scheduler is not available.");
                    return null;
                }
                object service = Activator.CreateInstance(scheduleType);
                object missing = Type.Missing;
                Invoke(service, "Connect", new object[] { missing, missing, missing, missing });
                return service;
            }
            catch (Exception ex)
            {
                warnings.Add("Task Scheduler: " + Unwrap(ex));
                return null;
            }
        }

        static object Invoke(object com, string name, object[] args)
        {
            return com.GetType().InvokeMember(name, BindingFlags.InvokeMethod | BindingFlags.Public, null, com, args);
        }

        static object GetProp(object com, string name)
        {
            return GetProp(com, name, null);
        }

        static object GetProp(object com, string name, object[] args)
        {
            return com.GetType().InvokeMember(name, BindingFlags.GetProperty | BindingFlags.Public, null, com, args);
        }

        static void SetProp(object com, string name, object value)
        {
            com.GetType().InvokeMember(name, BindingFlags.SetProperty | BindingFlags.Public, null, com, new object[] { value });
        }

        static object GetItem(object collection, int index)
        {
            try
            {
                return GetProp(collection, "Item", new object[] { index });
            }
            catch
            {
                return Invoke(collection, "Item", new object[] { index });
            }
        }

        static int CountOf(object collection)
        {
            return Convert.ToInt32(GetProp(collection, "Count"));
        }

        static bool AsBool(object value)
        {
            if (value is bool) return (bool)value;
            if (value == null) return false;
            return Convert.ToInt32(value) != 0;
        }

        static string Unwrap(Exception ex)
        {
            if (ex is TargetInvocationException && ex.InnerException != null) return ex.InnerException.Message;
            return ex.Message;
        }

        static int HResult(Exception ex)
        {
            Exception inner = ex;
            if (inner is TargetInvocationException && inner.InnerException != null) inner = inner.InnerException;
            System.Runtime.InteropServices.COMException com = inner as System.Runtime.InteropServices.COMException;
            if (com != null) return com.ErrorCode;
            return -1;
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args != null && args.Length > 0 && args[0] == "--dump")
            {
                try
                {
                    Snapshot snap = new Snapshot();
                    Startup.ScanStartup(snap);
                    string path = Path.Combine(Path.GetTempPath(), "WindowsL-scan.txt");
                    using (StreamWriter writer = new StreamWriter(path, false, Encoding.UTF8))
                    {
                        writer.WriteLine(snap.summary);
                        writer.WriteLine(snap.warning);
                        writer.WriteLine("ITEMS " + snap.items.Count);
                        writer.WriteLine("LOCATIONS " + snap.locations.Count);
                        for (int i = 0; i < snap.locations.Count; i++)
                        {
                            LocationRow row = snap.locations[i];
                            writer.WriteLine("LOC\t" + row.count + "\t" + row.title + "\t" + row.path);
                        }
                    }
                    return 0;
                }
                catch (Exception ex)
                {
                    File.WriteAllText(Path.Combine(Path.GetTempPath(), "WindowsL-scan.txt"), ex.ToString());
                    return 1;
                }
            }

            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainForm());
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.ToString(), "WindowsL");
                return 1;
            }
        }
    }

    sealed class MainForm : Form
    {
        readonly ListView list;
        readonly TextBox details;
        readonly TextBox filter;
        readonly Label summary;
        readonly Label warning;
        readonly Button enableButton;
        readonly Button disableButton;
        Snapshot current = new Snapshot();

        public MainForm()
        {
            Text = "WindowsL";
            Font = new Font("Segoe UI", 9f);
            ClientSize = new Size(1100, 700);
            MinimumSize = new Size(820, 520);
            StartPosition = FormStartPosition.CenterScreen;
            Icon = (Icon)SystemIcons.Application.Clone();

            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 76;

            Button refresh = MakeButton("Refresh", 8, delegate { Rescan(); });
            enableButton = MakeButton("Enable", 104, delegate { SetEnabled(true); });
            disableButton = MakeButton("Disable", 200, delegate { SetEnabled(false); });
            Button create = MakeButton("New task", 296, delegate { CreateTask(); });
            Button locations = MakeButton("Locations", 392, delegate { ShowLocations(); });

            Label filterLabel = new Label();
            filterLabel.Text = "Filter";
            filterLabel.SetBounds(496, 14, 40, 20);

            filter = new TextBox();
            filter.SetBounds(540, 10, 240, 24);
            filter.TextChanged += delegate { BindItems(); };

            summary = new Label();
            summary.Dock = DockStyle.Bottom;
            summary.Height = 28;
            summary.Padding = new Padding(8, 6, 8, 0);
            summary.AutoEllipsis = true;
            summary.Text = "Reading startup entries...";

            top.Controls.Add(refresh);
            top.Controls.Add(enableButton);
            top.Controls.Add(disableButton);
            top.Controls.Add(create);
            top.Controls.Add(locations);
            top.Controls.Add(filterLabel);
            top.Controls.Add(filter);
            top.Controls.Add(summary);

            warning = new Label();
            warning.Dock = DockStyle.Bottom;
            warning.Height = 40;
            warning.ForeColor = Color.DarkRed;
            warning.Padding = new Padding(8, 4, 8, 0);
            warning.Visible = false;

            details = new TextBox();
            details.Dock = DockStyle.Bottom;
            details.Multiline = true;
            details.ReadOnly = true;
            details.ScrollBars = ScrollBars.Vertical;
            details.Height = 150;
            details.Font = new Font("Consolas", 9f);

            list = new ListView();
            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.GridLines = true;
            list.HideSelection = false;
            list.Columns.Add("Name", 180);
            list.Columns.Add("State", 64);
            list.Columns.Add("Kind", 80);
            list.Columns.Add("Scope", 130);
            list.Columns.Add("Publisher", 160);
            list.Columns.Add("Location", 240);
            list.Columns.Add("Command", 320);
            list.SelectedIndexChanged += delegate { ShowDetails(); };
            list.DoubleClick += delegate
            {
                Item item = SelectedItem();
                if (item == null) return;
                item.expanded = !item.expanded;
                ShowDetails();
            };

            Controls.Add(list);
            Controls.Add(details);
            Controls.Add(warning);
            Controls.Add(top);

            KeyPreview = true;
            KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.F5)
                {
                    Rescan();
                    e.Handled = true;
                }
            };
            Shown += delegate { Rescan(); };
        }

        static Button MakeButton(string text, int left, EventHandler onClick)
        {
            Button button = new Button();
            button.Text = text;
            button.SetBounds(left, 8, 88, 28);
            button.Click += onClick;
            return button;
        }

        void Rescan()
        {
            UseWaitCursor = true;
            try
            {
                Snapshot snap = new Snapshot();
                Startup.ScanStartup(snap);
                current = snap;
                summary.Text = snap.summary;
                warning.Text = snap.warning;
                warning.Visible = snap.warning != null && snap.warning.Length > 0;
                BindItems();
                ShowDetails();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "WindowsL");
            }
            finally
            {
                UseWaitCursor = false;
            }
        }

        void BindItems()
        {
            string needle = filter.Text == null ? "" : filter.Text.Trim();
            list.BeginUpdate();
            list.Items.Clear();
            for (int i = 0; i < current.items.Count; i++)
            {
                Item item = current.items[i];
                if (!Matches(item, needle)) continue;
                ListViewItem row = new ListViewItem(item.name);
                row.SubItems.Add(item.enabled ? "On" : "Off");
                row.SubItems.Add(item.kind.ToString());
                row.SubItems.Add(item.scope);
                row.SubItems.Add(item.publisher);
                row.SubItems.Add(item.location);
                row.SubItems.Add(item.command);
                row.Tag = item;
                if (item.missing) row.ForeColor = Color.DarkRed;
                else if (!item.enabled) row.ForeColor = Color.Gray;
                list.Items.Add(row);
            }
            list.EndUpdate();
        }

        static bool Matches(Item item, string needle)
        {
            if (needle.Length == 0) return true;
            if (IndexOf(item.name, needle)) return true;
            if (IndexOf(item.command, needle)) return true;
            if (IndexOf(item.publisher, needle)) return true;
            if (IndexOf(item.location, needle)) return true;
            if (IndexOf(item.scope, needle)) return true;
            return false;
        }

        static bool IndexOf(string text, string needle)
        {
            if (text == null) return false;
            return text.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        Item SelectedItem()
        {
            if (list.SelectedItems.Count == 0) return null;
            return list.SelectedItems[0].Tag as Item;
        }

        void ShowDetails()
        {
            Item item = SelectedItem();
            enableButton.Enabled = item != null && item.canToggle && !item.enabled;
            disableButton.Enabled = item != null && item.canToggle && item.enabled;
            if (item == null)
            {
                details.Text = "Select a startup entry. Double-click it for every field. F5 refreshes the list.";
                return;
            }
            StringBuilder builder = new StringBuilder();
            int limit = item.expanded ? item.details.Count : Math.Min(6, item.details.Count);
            for (int i = 0; i < limit; i++)
            {
                builder.Append(item.details[i].label);
                builder.Append(": ");
                builder.AppendLine(item.details[i].value);
            }
            if (!item.expanded && item.details.Count > limit)
            {
                builder.Append("Double-click for the rest of the fields.");
            }
            details.Text = builder.ToString();
        }

        void SetEnabled(bool enabled)
        {
            Item item = SelectedItem();
            if (item == null) return;
            if (!item.canToggle)
            {
                MessageBox.Show(this, item.toggleHint, "WindowsL");
                return;
            }
            string verb = enabled ? "Turn on" : "Turn off";
            DialogResult answer = MessageBox.Show(this,
                verb + " \"" + item.name + "\" at startup?",
                "WindowsL",
                MessageBoxButtons.OKCancel,
                MessageBoxIcon.Question);
            if (answer != DialogResult.OK) return;
            string error;
            int hr = Startup.SetItemEnabled(item, enabled, out error);
            if (hr != 0)
            {
                MessageBox.Show(this, error, "WindowsL");
                return;
            }
            Rescan();
        }

        void CreateTask()
        {
            using (CreateTaskForm dialog = new CreateTaskForm())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string error;
                int hr = Startup.CreateStartupTask(dialog.TaskName, dialog.ExePath, dialog.Arguments, dialog.AtBoot, out error);
                if (hr != 0)
                {
                    MessageBox.Show(this, error.Length == 0 ? "Could not create the task." : error, "WindowsL");
                    return;
                }
                Rescan();
            }
        }

        void ShowLocations()
        {
            using (Form form = new Form())
            {
                form.Text = "WindowsL locations";
                form.StartPosition = FormStartPosition.CenterParent;
                form.ClientSize = new Size(900, 460);
                form.Font = Font;
                ListView view = new ListView();
                view.Dock = DockStyle.Fill;
                view.View = View.Details;
                view.FullRowSelect = true;
                view.GridLines = true;
                view.Columns.Add("Count", 70);
                view.Columns.Add("Title", 240);
                view.Columns.Add("Purpose", 320);
                view.Columns.Add("Path", 420);
                for (int i = 0; i < current.locations.Count; i++)
                {
                    LocationRow row = current.locations[i];
                    ListViewItem item = new ListViewItem(row.count.ToString());
                    item.SubItems.Add(row.title);
                    item.SubItems.Add(row.purpose);
                    item.SubItems.Add(row.path);
                    view.Items.Add(item);
                }
                form.Controls.Add(view);
                form.ShowDialog(this);
            }
        }
    }

    sealed class CreateTaskForm : Form
    {
        readonly TextBox nameBox;
        readonly TextBox exeBox;
        readonly TextBox argBox;
        readonly CheckBox bootBox;
        public string TaskName = "";
        public string ExePath = "";
        public string Arguments = "";
        public bool AtBoot;

        public CreateTaskForm()
        {
            Text = "New startup task";
            Font = new Font("Segoe UI", 9f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(520, 230);

            Label nameLabel = new Label();
            nameLabel.Text = "Name";
            nameLabel.SetBounds(16, 16, 80, 20);
            nameBox = new TextBox();
            nameBox.SetBounds(110, 14, 390, 24);

            Label exeLabel = new Label();
            exeLabel.Text = "Program";
            exeLabel.SetBounds(16, 52, 80, 20);
            exeBox = new TextBox();
            exeBox.SetBounds(110, 50, 290, 24);
            Button browse = new Button();
            browse.Text = "Browse...";
            browse.SetBounds(408, 48, 92, 26);
            browse.Click += delegate { Browse(); };

            Label argLabel = new Label();
            argLabel.Text = "Arguments";
            argLabel.SetBounds(16, 88, 80, 20);
            argBox = new TextBox();
            argBox.SetBounds(110, 86, 390, 24);

            bootBox = new CheckBox();
            bootBox.Text = "Run at boot instead of sign-in (may require an administrator)";
            bootBox.SetBounds(110, 122, 390, 24);

            Button ok = new Button();
            ok.Text = "Create";
            ok.SetBounds(110, 176, 100, 30);
            ok.Click += delegate { AcceptTask(); };
            Button cancel = new Button();
            cancel.Text = "Cancel";
            cancel.SetBounds(220, 176, 100, 30);
            cancel.DialogResult = DialogResult.Cancel;

            AcceptButton = ok;
            CancelButton = cancel;
            Controls.Add(nameLabel);
            Controls.Add(nameBox);
            Controls.Add(exeLabel);
            Controls.Add(exeBox);
            Controls.Add(browse);
            Controls.Add(argLabel);
            Controls.Add(argBox);
            Controls.Add(bootBox);
            Controls.Add(ok);
            Controls.Add(cancel);
        }

        void Browse()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Filter = "Programs (*.exe)|*.exe|All files|*.*";
                dialog.Title = "Program to start";
                if (dialog.ShowDialog(this) == DialogResult.OK) exeBox.Text = dialog.FileName;
            }
        }

        void AcceptTask()
        {
            TaskName = nameBox.Text == null ? "" : nameBox.Text.Trim();
            ExePath = exeBox.Text == null ? "" : exeBox.Text.Trim();
            Arguments = argBox.Text == null ? "" : argBox.Text;
            AtBoot = bootBox.Checked;
            if (TaskName.Length == 0)
            {
                MessageBox.Show(this, "Enter a task name.", "WindowsL");
                return;
            }
            if (ExePath.Length == 0 || !File.Exists(ExePath))
            {
                MessageBox.Show(this, "Choose a program that exists.", "WindowsL");
                return;
            }
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
