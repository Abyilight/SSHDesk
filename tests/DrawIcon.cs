using System;
using System.IO;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Collections.Generic;

class DrawIcon
{
    static byte[] Frame(int size)
    {
        using (var b = new Bitmap(size, size, PixelFormat.Format32bppArgb))
        using (Graphics g = Graphics.FromImage(b))
        using (var path = new GraphicsPath())
        using (var gradient = new LinearGradientBrush(new Point(5, 0), new Point(58, 63),
            Color.FromArgb(58,120,255), Color.FromArgb(32,70,213)))
        using (var p = new Pen(Color.White, 5.5f))
        using (var stream = new MemoryStream())
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.ScaleTransform(size / 64f, size / 64f);
            path.AddArc(2,2,28,28,180,90);
            path.AddArc(34,2,28,28,270,90);
            path.AddArc(34,34,28,28,0,90);
            path.AddArc(2,34,28,28,90,90);
            path.CloseFigure();
            g.FillPath(gradient, path);
            p.StartCap = p.EndCap = LineCap.Round;
            p.LineJoin = LineJoin.Round;
            g.DrawLines(p, new[] { new Point(17,20),new Point(29,31),new Point(17,42) });
            g.DrawLine(p,34,43,47,43);
            g.FillEllipse(Brushes.Aquamarine,42,15,9,9);
            b.Save(stream,ImageFormat.Png);
            return stream.ToArray();
        }
    }
    public static void Main(string[] args)
    {
        int[] sizes = {16,20,24,32,40,48,64,128,256};
        var frames = new List<byte[]>();
        using (var w = new BinaryWriter(File.Create(args[0])))
        {
            w.Write((ushort)0); w.Write((ushort)1); w.Write((ushort)sizes.Length);
            int offset = 6 + sizes.Length * 16;
            foreach (int n in sizes)
            {
                byte[] img = Frame(n);
                frames.Add(img);
                w.Write((byte)n); w.Write((byte)n); w.Write((ushort)0);
                w.Write((ushort)1); w.Write((ushort)32); w.Write(img.Length);
                w.Write(offset); offset += img.Length;
            }
            foreach (byte[] image in frames) w.Write(image);
        }
    }
}
