using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using System.Text;

namespace SSHDesk
{
    internal sealed class DedicatedProfile
    {
        public string Name, Sid, Id=Guid.NewGuid().ToString("N");
        public int Port;
        public bool NeedsCleanup, Legacy, Boot;
        // Per activation, not a permanent preference. Opted-in services pin
        // this choice in their exact registered command, not in legacy records.
        internal bool SubnetOnly;
        public StartupLink Startup;
        public string Bind="";
        public DedicatedProfile Copy() { return (DedicatedProfile)MemberwiseClone(); }
        public byte[] Verifier, HostSeed=Random(32);

        internal static byte[] Random(int n)
        {
            var data=new byte[n];
            using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(data);
            return data;
        }

        internal const string NameHint="Use an unused, non-reserved name of up to 20 letters, numbers, spaces, dots, underscores or hyphens. Start with a letter, number or underscore. Do not end with a space or dot.";
        internal static bool ValidName(string value)
        {
            return Input.ValidName(value) && !Regex.IsMatch(value.ToLowerInvariant(),
                @"\A(?:(?:administrator|guest|defaultaccount|wdagutilityaccount|sshd|system|localservice|networkservice|root)\z|(?:con|prn|aux|nul|com[0-9]|lpt[0-9]) *(?:\.|\z))");
        }

        public void Validate(bool requireSid=true)
        {
            if (!ValidName(Name)) throw new ArgumentException(NameHint);
            if (!Regex.IsMatch(Id??"", @"\A[a-f0-9]{32}\z") || Port<1 || Port>65535 ||
                HostSeed==null || HostSeed.Length!=32 || Verifier==null || Verifier.Length!=48 ||
                (requireSid && !Regex.IsMatch(Sid??"", @"\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z")))
                throw new InvalidDataException("The dedicated account record is invalid. Check the original PC and its configuration.");
        }

        public string KeyName {get{return "sshdesk-"+Id+".pub";}}
        public string KeyPath {get{return Path.Combine(Path.GetDirectoryName(Tools.ConfigPath),KeyName);}}
        public string RuleName {get{return "SSH Desk - Dedicated SSH admin ("+Name+")";}}

        public byte[] Encode()
        {
            Validate();
            byte[] data;
            using (var memory=new MemoryStream())
            using (var file=new BinaryWriter(memory))
            {
                file.Write("SSHDesk/2");
                file.Write(Name); file.Write(Sid); file.Write(Id); file.Write(Port);
                file.Write(Verifier); file.Write(HostSeed); file.Write(Bind); file.Write(Boot);
                file.Flush();
                data=memory.ToArray();
            }
            try {return ProtectedData.Protect(data,null,DataProtectionScope.LocalMachine);}
            finally {Array.Clear(data,0,data.Length);}
        }

        public static DedicatedProfile Decode(byte[] bytes)
        {
            byte[] data=ProtectedData.Unprotect(bytes,null,DataProtectionScope.LocalMachine);
            try
            {
                using (var memory=new MemoryStream(data))
                using (var file=new BinaryReader(memory))
                {
                    string version=file.ReadString();
                    if (version!="SSHDesk/1" && version!="SSHDesk/2") throw new InvalidDataException("Unknown account record version.");
                    var p=new DedicatedProfile{Name=file.ReadString(),Sid=file.ReadString(),Id=file.ReadString(),Port=file.ReadInt32(),
                        Verifier=file.ReadBytes(48),HostSeed=file.ReadBytes(32)};
                    if (version=="SSHDesk/2") {p.Bind=file.ReadString();p.Boot=file.ReadBoolean();}
                    p.Validate();
                    if (memory.Position!=memory.Length) throw new InvalidDataException("Unexpected account record data.");
                    return p;
                }
            }
            finally {Array.Clear(data,0,data.Length);}
        }
    }

    internal static class DedicatedFiles
    {
        private static readonly SecurityIdentifier Admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        private static readonly SecurityIdentifier SystemSid=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        private static readonly SecurityIdentifier Users=new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null);
        internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"SSH Desk");
        internal static string PathFor(DedicatedProfile p)
        {
            p.Validate();
            return Path.Combine(Root,p.Legacy?"dedicated.bin":"dedicated-"+p.Id+".bin");
        }
        private const FileSystemRights UnsafeRights=FileSystemRights.Write|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership|FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles;

        internal static void Trusted(string path,bool directory,bool confidential)
        {
            if ((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException("A dedicated SSH path is a symbolic link. Operation stopped.");
            FileSystemSecurity acl=directory ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
            var owner=(SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
            if (!owner.Equals(Admin) && !owner.Equals(SystemSid)) throw new IOException("An SSH Desk file has an unexpected owner. Check "+path);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
                if (rule.AccessControlType==AccessControlType.Allow && !rule.IdentityReference.Equals(Admin) && !rule.IdentityReference.Equals(SystemSid) &&
                    (confidential || (rule.FileSystemRights&UnsafeRights)!=0) && (rule.PropagationFlags&PropagationFlags.InheritOnly)==0)
                    throw new IOException("Access permissions are too broad for "+path);
        }

        internal static void EnsureRoot()
        {
            if (!Directory.Exists(Root))
            {
                var acl=new DirectorySecurity();
                acl.SetAccessRuleProtection(true,false);
                acl.SetOwner(Admin);
                foreach (var sid in new[]{Admin,SystemSid,Users})
                    acl.AddAccessRule(new FileSystemAccessRule(sid,sid==Users?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                Directory.CreateDirectory(Root,acl);
            }
            Trusted(Root,true,false);
        }

        private static FileSecurity Permissions(bool readable)
        {
            var acl=new FileSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.SetOwner(Admin);
            foreach (var sid in new[]{Admin,SystemSid}) acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
            if (readable) acl.AddAccessRule(new FileSystemAccessRule(Users,FileSystemRights.ReadAndExecute,AccessControlType.Allow));
            return acl;
        }

        internal static void WriteNew(string path,byte[] bytes,bool readable=false)
        {
            using (var stream=new FileStream(path,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,Permissions(readable)))
            {
                stream.Write(bytes,0,bytes.Length);
                stream.Flush(true);
            }
        }

        private static DedicatedProfile ReadRecord(string file)
        {
            Trusted(Root,true,false);
            Trusted(file,false,true);
            if (new FileInfo(file).Length>8192) throw new IOException("Unexpected SSH Desk account file size.");
            var p=DedicatedProfile.Decode(File.ReadAllBytes(file));
            p.Legacy=string.Equals(Path.GetFileName(file),"dedicated.bin",StringComparison.OrdinalIgnoreCase);
            if (!string.Equals(PathFor(p),file,StringComparison.OrdinalIgnoreCase))
                throw new IOException("The SSH administrator record does not match its file name.");
            return p;
        }

        public static List<DedicatedProfile> ReadAll(List<string> issues)
        {
            var list=new List<DedicatedProfile>();
            if (!Directory.Exists(Root)) return list;
            Trusted(Root,true,false);
            foreach (string file in Directory.GetFiles(Root,"dedicated*.bin"))
            {
                try
                {
                    var p=ReadRecord(file);
                    if (list.Any(x=>x.Id==p.Id || x.Sid==p.Sid || string.Equals(x.Name,p.Name,StringComparison.OrdinalIgnoreCase)))
                        throw new IOException("Duplicate SSH administrator record.");
                    list.Add(p);
                }
                catch (Exception ex) { issues.Add(Path.GetFileName(file)+": "+ex.Message); }
            }
            return list;
        }

        internal static void AssertSame(DedicatedProfile p)
        {
            var current=ReadRecord(PathFor(p));
            if (current.Sid!=p.Sid || current.Name!=p.Name || current.Id!=p.Id || !p.HostSeed.SequenceEqual(current.HostSeed))
                throw new InvalidOperationException("The managed account changed. Click Refresh.");
        }

        internal static void ReplacePrivate(string path,byte[] data)
        {
            string temp=path+"-"+Guid.NewGuid().ToString("N");
            WriteNew(temp,data);
            try
            {
                if (File.Exists(path)) {Trusted(path,false,true);File.Replace(temp,path,null);}
                else File.Move(temp,path);
            }
            finally {if (File.Exists(temp)) File.Delete(temp);}
        }

        public static void Save(DedicatedProfile p,bool initial)
        {
            EnsureRoot();
            string record=PathFor(p);
            if (initial) WriteNew(record,p.Encode());
            else
            {
                AssertSame(p);
                ReplacePrivate(record,p.Encode());
            }
            AssertSame(p);
        }

        public static void Forget(DedicatedProfile p)
        {
            AssertSame(p);
            File.Delete(PathFor(p));
        }

        public static void DeleteKey(DedicatedProfile p)
        {
            if (!File.Exists(p.KeyPath)) return;
            Trusted(p.KeyPath,false,true);
            File.Delete(p.KeyPath);
        }

        internal static string WorkerPath(string version=Program.Release)
        {
            string arch=Tools.NativePackage()=="Win32" ? "386" : Tools.NativePackage()=="ARM64" ? "arm64" : "amd64";
            return Path.Combine(Root,"SSHDeskEndpoint-"+version+"-"+arch+".exe");
        }

        public static string ExtractWorker()
        {
            EnsureRoot();
            string arch=Tools.NativePackage()=="Win32" ? "386" : Tools.NativePackage()=="ARM64" ? "arm64" : "amd64";
            string file=WorkerPath();
            using (var stream=typeof(DedicatedFiles).Assembly.GetManifestResourceStream(arch+".gz"))
            using (var gzip=new System.IO.Compression.GZipStream(stream,System.IO.Compression.CompressionMode.Decompress))
            using (var data=new MemoryStream())
            using (var hash=SHA256.Create())
            {
                gzip.CopyTo(data);
                byte[] exe=data.ToArray();
                if (!File.Exists(file)) WriteNew(file,exe,true);
                Trusted(file,false,false);
                if (new FileInfo(file).Length!=exe.Length || !hash.ComputeHash(exe).SequenceEqual(hash.ComputeHash(File.ReadAllBytes(file))))
                    throw new InvalidOperationException("The dedicated SSH component differs from this build. Review "+file);
                return file;
            }
        }
    }
}
