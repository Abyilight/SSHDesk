using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SSHDesk
{
    internal sealed class SshSession
    {
        public string User="", ProfileId="", WorkerId="";
        public int BackendPort, Owner, LoginProcess;
        public DateTime Started;
        public IPEndPoint Local, Remote;
        public bool Dedicated { get {return ProfileId!="";} }
        public bool Verified { get {return User!="";} }
        public bool CanEnd { get {return Verified && (Dedicated || Local.AddressFamily==AddressFamily.InterNetwork ||
            (Owner!=0 && Owner==LoginProcess));} }
        public string Account { get {return Verified?User:"Unverified";} }
        public string Source { get {return Remote.ToString();} }
        public string Port { get {return Local.Port.ToString();} }
        public string Since { get {return Started.ToLocalTime().ToString("MMM d, HH:mm:ss");} }
        public bool Same(SshSession other)
        {
            return other!=null && Started==other.Started && Owner==other.Owner && User==other.User &&
                ProfileId==other.ProfileId && WorkerId==other.WorkerId && LoginProcess==other.LoginProcess &&
                Local.Equals(other.Local) && Remote.Equals(other.Remote);
        }
        public bool IsBridgeFor(SshSession other)
        {
            return other.Dedicated && !Dedicated && IPAddress.IsLoopback(Remote.Address) &&
                IPAddress.IsLoopback(Local.Address) && Remote.Port==other.BackendPort;
        }
    }

    internal static partial class Listeners
    {
        // TCP_TABLE_OWNER_MODULE_CONNECTIONS includes the connection creation
        // FILETIME. Unlike an IP/port pair, this distinguishes reused sockets.
        internal static List<SshSession> Connections(ISet<int> ports)
        {
            var rows=new List<SshSession>();
            if (ports.Count==0) return rows;
            ReadConnections(rows,ports,false);
            if (Socket.OSSupportsIPv6) ReadConnections(rows,ports,true);
            return rows;
        }

        private static IPAddress Address(IntPtr row,int offset,bool v6)
        {
            var data=new byte[v6?16:4];
            Marshal.Copy(IntPtr.Add(row,offset),data,0,data.Length);
            return v6 ? new IPAddress(data,(uint)Marshal.ReadInt32(row,offset+16)) : new IPAddress(data);
        }
        private static int ReadPort(IntPtr row,int offset)
        {
            return (Marshal.ReadByte(row,offset)<<8)+Marshal.ReadByte(row,offset+1);
        }
        private static void ReadConnections(List<SshSession> rows,ISet<int> ports,bool v6)
        {
            int bytes=0;
            for (int attempt=0;attempt<5;attempt++)
            {
                IntPtr table=bytes==0 ? IntPtr.Zero : Marshal.AllocHGlobal(bytes);
                try
                {
                    int result=GetExtendedTcpTable(table,ref bytes,false,v6?23:2,7,0);
                    if (result==122) continue;
                    if (result!=0) throw new Win32Exception(result);
                    if (table==IntPtr.Zero) return;
                    // MIB_TCP{6}TABLE_OWNER_MODULE: 8-byte alignment, 16 module slots.
                    int count=Marshal.ReadInt32(table), stride=v6?192:160;
                    if (count<0 || count>(bytes-8)/stride) throw new InvalidDataException("Invalid Windows TCP table.");
                    for (int i=0;i<count;i++)
                    {
                        var row=IntPtr.Add(table,8+i*stride);
                        int port=ReadPort(row,v6?20:8);
                        if (!ports.Contains(port) || Marshal.ReadInt32(row,v6?48:0)!=5) continue;
                        long created=Marshal.ReadInt64(row,v6?56:24);
                        if (created<=0) continue;
                        rows.Add(new SshSession {
                            Local=new IPEndPoint(Address(row,v6?0:4,v6),port),
                            Remote=new IPEndPoint(Address(row,v6?24:12,v6),ReadPort(row,v6?44:16)),
                            Owner=Marshal.ReadInt32(row,v6?52:20), Started=DateTime.FromFileTimeUtc(created)
                        });
                    }
                    return;
                }
                finally {if (table!=IntPtr.Zero) Marshal.FreeHGlobal(table);}
            }
            throw new IOException("Unable to read current SSH connections. Click Refresh.");
        }

        private static readonly Regex Accepted=new Regex(
            @"\AAccepted [a-zA-Z0-9/_-]+ for (?<name>.{1,256}) from (?<ip>[0-9a-fA-F:.%]+) port (?<port>\d{1,5}) ssh2(?:\s|:|$)",
            RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(50));

        internal static void Associate(List<SshSession> rows,string payload,int pid,DateTime time)
        {
            var match=Accepted.Match(payload);
            IPAddress ip;
            int port;
            if (!match.Success || !IPAddress.TryParse(match.Groups["ip"].Value,out ip) ||
                !int.TryParse(match.Groups["port"].Value,out port)) return;
            string user=match.Groups["name"].Value;
            if (user.Any(char.IsControl)) return;
            // Log entries have no local address, so ambiguous matches are read-only.
            var found=rows.Where(x=>x.Started<=time && x.Remote.Port==port &&
                x.Remote.Address.MapToIPv6().Equals(ip.MapToIPv6())).ToArray();
            if (found.Length!=1 || found[0].Verified) return;
            found[0].User=user;
            found[0].LoginProcess=pid;
        }

        private static bool IsServer(int pid,string folder)
        {
            try
            {
                using (var process=Process.GetProcessById(pid))
                {
                    if (process.ProcessName!="sshd" && process.ProcessName!="sshd-session") return false;
                    return string.Equals(Path.GetDirectoryName(process.MainModule.FileName),folder,StringComparison.OrdinalIgnoreCase);
                }
            }
            catch (Exception) {return false;}
        }

        internal static List<SshSession> NativeSessions(IEnumerable<SshSession> dedicated)
        {
            string exe=Tools.ServerPath();
            if (exe==null) return new List<SshSession>();
            var ports=new HashSet<int>(Read().Select(x=>x.Port));
            var sessions=Connections(ports).Where(s=>!dedicated.Any(s.IsBridgeFor) &&
                IsServer(s.Owner,Path.GetDirectoryName(exe))).ToList();
            if (sessions.Count==0) return sessions;
            var earliest=sessions.Min(s=>s.Started);
            try
            {
                var query=new EventLogQuery("OpenSSH/Operational",PathType.LogName,
                    "*[System[Provider[@Name='OpenSSH'] and (EventID=4)]]") {ReverseDirection=true};
                using (var reader=new EventLogReader(query))
                {
                    for (int read=0;read<4096 && sessions.Any(s=>!s.Verified);read++)
                    using (var item=reader.ReadEvent())
                    {
                        if (item==null) break;
                        if (!item.TimeCreated.HasValue) continue;
                        var time=item.TimeCreated.Value.ToUniversalTime();
                        if (time<earliest) break;
                        var values=item.Properties;
                        if (values.Count!=2 || item.UserId==null || !item.UserId.IsWellKnown(System.Security.Principal.WellKnownSidType.LocalSystemSid)) continue;
                        string origin=values[0].Value as string;
                        if (origin=="sshd" || origin=="sshd-session" || origin=="sshd-auth")
                            Associate(sessions,values[1].Value as string??"",item.ProcessId??0,time);
                    }
                }
            }
            catch (EventLogException) { } // No log evidence: show a socket, never invent a login.
            catch (UnauthorizedAccessException) { }
            return sessions;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TcpRow {public int State,Local,Port,Remote,RemotePort;}
        [DllImport("iphlpapi.dll")]
        private static extern int SetTcpEntry(ref TcpRow row);

        internal static void EndIPv4(SshSession selected)
        {
            if (!selected.Verified || selected.Local.AddressFamily!=AddressFamily.InterNetwork ||
                selected.Remote.AddressFamily!=AddressFamily.InterNetwork)
                throw new InvalidOperationException("Unverified IPv4 connection.");
            var row=new TcpRow {
                State=12, Local=BitConverter.ToInt32(selected.Local.Address.GetAddressBytes(),0),
                Remote=BitConverter.ToInt32(selected.Remote.Address.GetAddressBytes(),0),
                Port=(ushort)IPAddress.HostToNetworkOrder((short)selected.Local.Port),
                RemotePort=(ushort)IPAddress.HostToNetworkOrder((short)selected.Remote.Port)
            };
            int code=SetTcpEntry(ref row);
            if (code!=0) throw new Win32Exception(code);
        }

        internal static void Disconnect(SshSession selected)
        {
            if (selected.Dedicated || !selected.CanEnd) throw new InvalidOperationException("Unverified connection.");
            var current=NativeSessions(new SshSession[0]);
            if (!current.Any(selected.Same)) throw new InvalidOperationException("The SSH connection changed or ended. Refresh and try again.");
            if (selected.Local.AddressFamily==AddressFamily.InterNetwork)
            {
                EndIPv4(selected);
                return;
            }
            // IPv6 has no SetTcpEntry equivalent. Only an independently verified,
            // single-connection sshd-session child may be ended. Never kill sshd.
            using (var child=Process.GetProcessById(selected.Owner))
            {
                string expected=Path.Combine(Path.GetDirectoryName(Tools.ServerPath()),"sshd-session.exe");
                if (child.Handle==IntPtr.Zero || child.Id==ServerProcess() ||
                    !string.Equals(child.MainModule.FileName,expected,StringComparison.OrdinalIgnoreCase) ||
                    current.Count(x=>x.Owner==child.Id)!=1 || !NativeSessions(new SshSession[0]).Any(selected.Same))
                    throw new InvalidOperationException("Windows could not isolate this IPv6 session. Disconnect from the client instead.");
                child.Kill();
            }
        }
    }
}
