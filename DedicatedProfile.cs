using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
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
        public bool NeedsCleanup;
        public byte[] Verifier, HostSeed=Random(32);

        internal static byte[] Random(int n)
        {
            var data=new byte[n];
            using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(data);
            return data;
        }

        internal static bool ValidName(string value)
        {
            return Regex.IsMatch(value??"", @"\A[a-z][a-z0-9_-]{0,19}\z") &&
                !Regex.IsMatch(value,@"\A(administrator|guest|defaultaccount|wdagutilityaccount|sshd|system|localservice|networkservice|root|con|prn|aux|nul|com[0-9]|lpt[0-9])\z");
        }

        public void Validate(bool requireSid=true)
        {
            if (!ValidName(Name)) throw new ArgumentException("Choose a new name starting with a lowercase letter. Use up to 20 lowercase letters, digits, hyphens or underscores.");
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
                file.Write("SSHDesk/1");
                file.Write(Name); file.Write(Sid); file.Write(Id); file.Write(Port);
                file.Write(Verifier); file.Write(HostSeed);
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
                    if (file.ReadString()!="SSHDesk/1") throw new InvalidDataException("Unknown account record version.");
                    var p=new DedicatedProfile{Name=file.ReadString(),Sid=file.ReadString(),Id=file.ReadString(),Port=file.ReadInt32(),
                        Verifier=file.ReadBytes(48),HostSeed=file.ReadBytes(32)};
                    p.Validate();
                    if (memory.Position!=memory.Length) throw new InvalidDataException("Unexpected account record data.");
                    return p;
                }
            }
            finally {Array.Clear(data,0,data.Length);}
        }
    }

    internal sealed class BindAddress
    {
        public string Address;
        public int Prefix;
        public bool Loopback {get{return Address=="127.0.0.1";}}
        public string Cidr {get{return Address+"/"+Prefix;}}
        public override string ToString() {return Address+(Loopback?"   ·   This PC only":"   ·   Private subnet /"+Prefix);}
        internal static bool Private(IPAddress a)
        {
            byte[] b=a.GetAddressBytes();
            return b.Length==4 && (b[0]==10 || b[0]==172 && b[1]>=16 && b[1]<=31 || b[0]==192 && b[1]==168);
        }
        public static BindAddress[] Options()
        {
            var addresses=new List<BindAddress>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus!=OperationalStatus.Up || nic.NetworkInterfaceType==NetworkInterfaceType.Loopback) continue;
                foreach (var ip in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ip.Address.AddressFamily!=AddressFamily.InterNetwork || !Private(ip.Address)) continue;
                    int bits=ip.IPv4Mask.GetAddressBytes().Sum(b=>Convert.ToString(b,2).Count(c=>c=='1'));
                    if (bits>0 && bits<32) addresses.Add(new BindAddress{Address=ip.Address.ToString(),Prefix=Math.Max(16,bits)});
                }
            }
            addresses.Add(new BindAddress{Address="127.0.0.1",Prefix=32});
            return addresses.ToArray();
        }
    }

    internal static class DedicatedFiles
    {
        private static readonly SecurityIdentifier Admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        private static readonly SecurityIdentifier SystemSid=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        private static readonly SecurityIdentifier Users=new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null);
        internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"SSH Desk");
        private static readonly string Record=Path.Combine(Root,"dedicated.bin");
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

        private static void EnsureRoot()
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

        public static DedicatedProfile Read()
        {
            if (!Directory.Exists(Root)) return null;
            Trusted(Root,true,false);
            if (!File.Exists(Record)) return null;
            Trusted(Record,false,true);
            if (new FileInfo(Record).Length>8192) throw new IOException("Unexpected SSH Desk account file size.");
            return DedicatedProfile.Decode(File.ReadAllBytes(Record));
        }

        internal static void AssertSame(DedicatedProfile p)
        {
            var current=Read();
            if (current==null || current.Sid!=p.Sid || current.Name!=p.Name || current.Id!=p.Id)
                throw new InvalidOperationException("The managed account changed. Reopen the SSH admin panel.");
        }

        public static void Save(DedicatedProfile p,bool initial)
        {
            EnsureRoot();
            if (initial) WriteNew(Record,p.Encode());
            else
            {
                AssertSame(p);
                string temp=Record+"-"+Guid.NewGuid().ToString("N");
                WriteNew(temp,p.Encode());
                try {File.Replace(temp,Record,null);}
                finally {if (File.Exists(temp)) File.Delete(temp);}
            }
            AssertSame(p);
        }

        public static void Forget(DedicatedProfile p)
        {
            AssertSame(p);
            File.Delete(Record);
        }

        public static void DeleteKey(DedicatedProfile p)
        {
            if (!File.Exists(p.KeyPath)) return;
            Trusted(p.KeyPath,false,true);
            File.Delete(p.KeyPath);
        }

        public static string ExtractWorker()
        {
            EnsureRoot();
            string arch=Tools.NativePackage()=="Win32" ? "386" : Tools.NativePackage()=="ARM64" ? "arm64" : "amd64";
            string file=Path.Combine(Root,"SSHDeskEndpoint-1.4.0-"+arch+".exe");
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
