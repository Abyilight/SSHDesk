using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SSHDesk
{
    // A private IPv4 address does not imply that Windows trusts the adapter.
    // Never treat a failed policy query as a disabled firewall.
    internal enum LanMode { Unknown, NotPrivate, FirewallUnavailable, InboundBlocked, Rule, SubnetOnly }

    internal sealed class BindAddress
    {
        public string Address;
        public int Prefix;
        internal int InterfaceIndex;
        internal LanMode Mode;
        public bool Loopback {get{return Address=="127.0.0.1" && Prefix==32;}}
        public string Cidr {get{return Address+"/"+Prefix;}}
        public bool SubnetOnly {get{return !Loopback && Mode==LanMode.SubnetOnly;}}
        public bool RequiresRule {get{return !Loopback && Mode==LanMode.Rule;}}
        public bool CanUse {get{return Loopback || SubnetOnly || RequiresRule;}}
        public string Subnet
        {
            get
            {
                var bytes=IPAddress.Parse(Address).GetAddressBytes();
                for (int i=0;i<bytes.Length;i++)
                    bytes[i]=(byte)(bytes[i] & (255 << Math.Min(8,Math.Max(0,8*(i+1)-Prefix))));
                return new IPAddress(bytes)+"/"+Prefix;
            }
        }
        public string Notice
        {
            get
            {
                if (Loopback || RequiresRule) return "";
                if (SubnetOnly) return "Windows Firewall is off for this private network. SSH Desk limits clients to "+
                    Subnet+" on this port. No firewall rule will be added.";
                const string retry=" Choose This PC only or refresh after checking network settings.";
                if (Mode==LanMode.NotPrivate) return "Windows does not classify this connection as Private."+retry;
                if (Mode==LanMode.FirewallUnavailable) return "Windows Firewall status could not be verified."+retry;
                if (Mode==LanMode.InboundBlocked) return "Windows Firewall blocks incoming connections on this network."+retry;
                return "SSH Desk could not verify a private network on this adapter."+retry;
            }
        }
        public string Scope
        {
            get
            {
                if (!CanUse) throw new InvalidOperationException(Notice);
                if (Loopback) return "Only this PC can connect.";
                if (SubnetOnly) return Notice+" Continue only on a trusted network.";
                return "Add a private LAN firewall rule for this port. SSH Desk limits clients to "+Subnet+".";
            }
        }
        public override string ToString()
        {
            if (Loopback) return Address+"   ·   This PC only";
            if (CanUse) return Cidr+"   ·   Private";
            return Address+"   ·   "+(Mode==LanMode.NotPrivate?"Not Private":"Unavailable");
        }

        internal static bool Private(IPAddress a)
        {
            byte[] b=a.GetAddressBytes();
            return b.Length==4 && (b[0]==10 || b[0]==172 && b[1]>=16 && b[1]<=31 || b[0]==192 && b[1]==168);
        }

        // One adapter can have multiple connection profiles. Require every
        // matching record to be Private; another NIC's status is irrelevant.
        internal static LanMode Classify(int index,ILookup<int,int> categories,LanMode privateMode)
        {
            if (!categories.Contains(index)) return LanMode.Unknown;
            return categories[index].All(c=>c==1) ? privateMode : LanMode.NotPrivate;
        }

        private static ILookup<int,int> Categories()
        {
            var pairs=new List<KeyValuePair<int,int>>();
            var options=new EnumerationOptions {Timeout=TimeSpan.FromSeconds(3),Rewindable=false};
            using (var search=new ManagementObjectSearcher(@"root\StandardCimv2",
                "SELECT InterfaceIndex, NetworkCategory FROM MSFT_NetConnectionProfile",options))
            using (var results=search.Get())
                foreach (ManagementObject row in results)
                    using (row)
                    {
                        if (row["InterfaceIndex"]==null) continue;
                        pairs.Add(new KeyValuePair<int,int>(Convert.ToInt32(row["InterfaceIndex"]),
                            row["NetworkCategory"]==null ? -1 : Convert.ToInt32(row["NetworkCategory"])));
                    }
            return pairs.ToLookup(p=>p.Key,p=>p.Value);
        }

        public static BindAddress[] Options()
        {
            var addresses=new List<BindAddress>();
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus!=OperationalStatus.Up || nic.NetworkInterfaceType==NetworkInterfaceType.Loopback ||
                        !nic.Supports(NetworkInterfaceComponent.IPv4)) continue;
                    var props=nic.GetIPProperties();
                    var ipv4=props.GetIPv4Properties();
                    if (ipv4==null) continue;
                    foreach (var ip in props.UnicastAddresses)
                    {
                        if (ip.Address.AddressFamily!=AddressFamily.InterNetwork || !Private(ip.Address)) continue;
                        int bits=ip.IPv4Mask.GetAddressBytes().Sum(b=>Convert.ToString(b,2).Count(c=>c=='1'));
                        if (bits>0 && bits<32) addresses.Add(new BindAddress{Address=ip.Address.ToString(),
                            Prefix=Math.Max(16,bits),InterfaceIndex=ipv4.Index});
                    }
                }
                if (addresses.Count>0)
                {
                    var categories=Categories();
                    var mode=DedicatedFirewall.PrivateMode();
                    foreach (var a in addresses)
                        a.Mode=addresses.Count(b=>b.Address==a.Address)==1 ?
                            Classify(a.InterfaceIndex,categories,mode) : LanMode.Unknown;
                }
            }
            catch (Exception) // Offline, missing WMI provider or inaccessible adapter: local access still works.
            {
                foreach (var a in addresses) a.Mode=LanMode.Unknown;
            }
            addresses.Add(new BindAddress{Address="127.0.0.1",Prefix=32});
            return addresses.OrderBy(a=>a.RequiresRule?0:a.SubnetOnly?1:a.Loopback?2:3).ToArray();
        }

        internal static BindAddress ForStartup(IEnumerable<BindAddress> options,string cidr,bool subnetOnly)
        {
            return options.FirstOrDefault(a=>a.Cidr==cidr && a.CanUse && a.SubnetOnly==subnetOnly);
        }

        internal void CheckSelection(IEnumerable<BindAddress> available)
        {
            if (!CanUse) throw new InvalidOperationException(Notice);
            var selected=available.FirstOrDefault(a=>a.Cidr==Cidr && a.InterfaceIndex==InterfaceIndex);
            if (selected!=null && !selected.CanUse) throw new InvalidOperationException(selected.Notice);
            if (selected==null || selected.Mode!=Mode)
                throw new InvalidOperationException("The network or Windows Firewall status changed. Click Refresh and confirm the address again.");
        }

        internal void Recheck()
        {
            if (!Loopback) CheckSelection(Options());
        }
    }
}
