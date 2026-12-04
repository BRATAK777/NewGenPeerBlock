using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

// logotool <source.webp> <sortie sans extension> : recadre le carré, écrit <sortie>.png (256 px),
// <sortie>-1024.png et <sortie>.ico (16 à 256 px).
var thread = new Thread(() => Run(args[0], args[1]));
thread.SetApartmentState(ApartmentState.STA);
thread.Start();
thread.Join();

static void Run(string source, string output)
{
    var frame = BitmapDecoder.Create(new Uri(source), BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad).Frames[0];
    BitmapSource bgra = new FormatConvertedBitmap(frame, PixelFormats.Bgra32, null, 0);
    int w = bgra.PixelWidth, h = bgra.PixelHeight;
    var px = new byte[w * h * 4];
    bgra.CopyPixels(px, w * 4, 0);
    int minX = w, minY = h, maxX = 0, maxY = 0;
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++)
        if (px[(y * w + x) * 4 + 3] > 16) { minX = Math.Min(minX, x); maxX = Math.Max(maxX, x); minY = Math.Min(minY, y); maxY = Math.Max(maxY, y); }
    // Le dessin utile, centré dans un carré transparent (une image pas carrée n'est ni coupée ni déformée).
    int bw = maxX - minX + 1, bh = maxY - minY + 1, side = Math.Max(bw, bh);
    var useful = new CroppedBitmap(bgra, new Int32Rect(minX, minY, bw, bh));
    var canvas = new DrawingVisual();
    using (var dc = canvas.RenderOpen()) dc.DrawImage(useful, new Rect((side - bw) / 2.0, (side - bh) / 2.0, bw, bh));
    var target = new RenderTargetBitmap(side, side, 96, 96, PixelFormats.Pbgra32);
    target.Render(canvas);
    BitmapSource cropped = new FormatConvertedBitmap(target, PixelFormats.Bgra32, null, 0);
    cropped.Freeze();
    var square = new Int32Rect(minX, minY, bw, bh);

    SavePng(Resize(cropped, 1024), output + "-1024.png");
    SavePng(Resize(cropped, 256), output + ".png");
    WriteIco(cropped, [16, 20, 24, 32, 40, 48, 64, 128, 256], output + ".ico");
    Console.WriteLine($"{Path.GetFileName(output)} : dessin {square.Width}x{square.Height} à {square.X},{square.Y}, carré de {side} px");
}

static BitmapSource Resize(BitmapSource image, int size)
{
    // Réduction par étapes (÷2 au plus à chaque fois) : plus net qu'un seul grand saut.
    BitmapSource current = image;
    while (current.PixelWidth / 2 >= size) current = Draw(current, current.PixelWidth / 2);
    return Draw(current, size);
}

static BitmapSource Draw(BitmapSource image, int size)
{
    var visual = new DrawingVisual();
    RenderOptions.SetBitmapScalingMode(visual, BitmapScalingMode.HighQuality);
    using (var dc = visual.RenderOpen()) dc.DrawImage(image, new Rect(0, 0, size, size));
    var target = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
    target.Render(visual);
    var result = new FormatConvertedBitmap(target, PixelFormats.Bgra32, null, 0);
    result.Freeze();
    return result;
}

static void SavePng(BitmapSource image, string path)
{
    var encoder = new PngBitmapEncoder();
    encoder.Frames.Add(BitmapFrame.Create(image));
    using var file = File.Create(path);
    encoder.Save(file);
}

static byte[] PngBytes(BitmapSource image)
{
    var encoder = new PngBitmapEncoder();
    encoder.Frames.Add(BitmapFrame.Create(image));
    using var ms = new MemoryStream();
    encoder.Save(ms);
    return ms.ToArray();
}

// .ico : petites tailles en BMP 32 bits (lues partout, y compris par System.Drawing.Icon), 128 et 256 en PNG.
static byte[] DibBytes(BitmapSource image)
{
    int s = image.PixelWidth;
    var px = new byte[s * s * 4];
    image.CopyPixels(px, s * 4, 0);
    using var ms = new MemoryStream();
    using var bw = new BinaryWriter(ms);
    bw.Write(40); bw.Write(s); bw.Write(s * 2); bw.Write((short)1); bw.Write((short)32);
    bw.Write(0); bw.Write(0); bw.Write(0); bw.Write(0); bw.Write(0); bw.Write(0);
    for (int y = s - 1; y >= 0; y--) bw.Write(px, y * s * 4, s * 4); // de bas en haut
    int maskRow = ((s + 31) / 32) * 4;
    bw.Write(new byte[maskRow * s]); // masque ET vide : la transparence vient du canal alpha
    return ms.ToArray();
}

static void WriteIco(BitmapSource image, int[] sizes, string path)
{
    var images = sizes.Select(s => (Size: s, Data: s >= 128 ? PngBytes(Resize(image, s)) : DibBytes(Resize(image, s)))).ToList();
    using var bw = new BinaryWriter(File.Create(path));
    bw.Write((short)0); bw.Write((short)1); bw.Write((short)images.Count);
    int offset = 6 + 16 * images.Count;
    foreach (var (size, data) in images)
    {
        bw.Write((byte)(size >= 256 ? 0 : size)); bw.Write((byte)(size >= 256 ? 0 : size));
        bw.Write((byte)0); bw.Write((byte)0); bw.Write((short)1); bw.Write((short)32);
        bw.Write(data.Length); bw.Write(offset);
        offset += data.Length;
    }
    foreach (var (_, data) in images) bw.Write(data);
}
