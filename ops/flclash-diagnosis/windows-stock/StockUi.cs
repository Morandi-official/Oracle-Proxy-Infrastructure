using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using Accessibility;

public static class FlClashLabInput
{
    public sealed class Control
    {
        internal IAccessible Accessible;
        internal int ChildId;
        public string Name;
        public string Value;
        public int Role;
        public bool HasAction;
        public bool Focused;
        public Rectangle Bounds;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Point { public int X, Y; }

    [DllImport("oleacc.dll")]
    private static extern int AccessibleObjectFromWindow(IntPtr window, uint id, ref Guid iid,
        [MarshalAs(UnmanagedType.Interface)] out IAccessible result);

    [DllImport("oleacc.dll")]
    private static extern int AccessibleChildren(IAccessible parent, int start, int count,
        [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 2, ArraySubType = UnmanagedType.Struct)] object[] children,
        out int fetched);

    [DllImport("user32.dll")] private static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] private static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] private static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window, uint flag);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool PostMessage(IntPtr window, uint message, UIntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr childAfter, string className, string title);

    public static bool OwnsForeground(IntPtr window)
    {
        return window != IntPtr.Zero && GetForegroundWindow() == window;
    }

    public static bool IsVisible(IntPtr window) { return IsWindowVisible(window); }

    public static Control[] Controls(IntPtr window)
    {
        IntPtr view = FindWindowEx(window, IntPtr.Zero, "FLUTTERVIEW", null);
        if (view == IntPtr.Zero) return new Control[0];
        // The official Flutter engine provides the Win32 accessibility tree via MSAA.
        Guid iid = typeof(IAccessible).GUID;
        IAccessible root;
        if (AccessibleObjectFromWindow(view, unchecked((uint)-4), ref iid, out root) != 0 || root == null)
            return new Control[0];

        var controls = new List<Control>();
        var queue = new Queue<Control>();
        queue.Enqueue(new Control { Accessible = root });
        for (int checkedNodes = 0; queue.Count > 0 && checkedNodes < 256; checkedNodes++)
        {
            Control node = queue.Dequeue();
            IAccessible accessible = node.Accessible;
            int childId = node.ChildId;
            try
            {
                int state = Convert.ToInt32(accessible.get_accState(childId));
                if ((state & 0x18001) == 0) // Invisible, offscreen or unavailable.
                {
                    int x, y, width, height;
                    accessible.accLocation(out x, out y, out width, out height, childId);
                    node.Bounds = new Rectangle(x, y, width, height);
                    node.Name = accessible.get_accName(childId) ?? "";
                    node.Role = Convert.ToInt32(accessible.get_accRole(childId));
                    node.Focused = (state & 4) != 0;
                    if (node.Role == 42) // ROLE_SYSTEM_TEXT
                    {
                        try { node.Value = accessible.get_accValue(childId); }
                        catch (COMException) { }
                    }
                    try { node.HasAction = !string.IsNullOrEmpty(accessible.get_accDefaultAction(childId)); }
                    catch (COMException) { }
                    if (width > 0 && height > 0) controls.Add(node);
                }
            }
            catch (COMException) { }
            if (childId != 0) continue;
            try
            {
                int count = Math.Min(accessible.accChildCount, 256);
                if (count == 0) continue;
                var children = new object[count];
                int fetched;
                if (AccessibleChildren(accessible, 0, count, children, out fetched) < 0) continue;
                for (int i = 0; i < fetched; i++)
                {
                    IAccessible child = children[i] as IAccessible;
                    if (child != null) queue.Enqueue(new Control { Accessible = child });
                    else if (children[i] is int) queue.Enqueue(new Control { Accessible = accessible, ChildId = (int)children[i] });
                }
            }
            catch (COMException) { }
        }
        return controls.ToArray();
    }

    public static void Invoke(IntPtr window, Control control)
    {
        if (control.HasAction)
        {
            try { control.Accessible.accDoDefaultAction(control.ChildId); return; }
            catch (COMException) { }
        }
        Click(window, control);
    }

    public static void Click(IntPtr window, Control control)
    {
        SetForegroundWindow(window);
        var point = new Point { X = control.Bounds.Left + control.Bounds.Width / 2,
            Y = control.Bounds.Top + control.Bounds.Height / 2 };
        IntPtr hit = WindowFromPoint(point);
        if (hit == IntPtr.Zero || GetAncestor(hit, 2) != window || !SetCursorPos(point.X, point.Y))
            throw new InvalidOperationException("STOCK_FLCLASH_CONTROL_NOT_ON_OWNED_WINDOW");
        mouse_event(2, 0, 0, 0, UIntPtr.Zero);
        mouse_event(4, 0, 0, 0, UIntPtr.Zero);
    }

    public static void ToggleRunning() { Press(new byte[] { 0x11, 0x10, 0x78 }); }

    public static void TypeText(IntPtr window, string text)
    {
        IntPtr view = FindWindowEx(window, IntPtr.Zero, "FLUTTERVIEW", null);
        if (view == IntPtr.Zero || !OwnsForeground(window))
            throw new InvalidOperationException("STOCK_FLCLASH_TEXT_WINDOW_NOT_FOREGROUND");
        foreach (char character in text)
        {
            // Flutter's Windows keyboard manager dispatches standalone WM_CHAR as text input.
            if (!PostMessage(view, 0x0102, new UIntPtr(character), new IntPtr(1)))
                throw new InvalidOperationException("STOCK_FLCLASH_TEXT_INPUT_FAILED");
        }
    }

    private static void Press(byte[] keys)
    {
        foreach (byte key in keys) keybd_event(key, 0, 0, UIntPtr.Zero);
        for (int i = keys.Length - 1; i >= 0; i--) keybd_event(keys[i], 0, 2, UIntPtr.Zero);
    }

    public static bool Capture(IntPtr window, string file)
    {
        Rect rect;
        if (!IsVisible(window) || !GetWindowRect(window, out rect)) return false;
        int width = rect.Right - rect.Left, height = rect.Bottom - rect.Top;
        if (width < 1 || height < 1 || width > 2048 || height > 2048) return false;
        using (var bitmap = new Bitmap(width, height))
        using (var graphics = Graphics.FromImage(bitmap))
        {
            IntPtr dc = graphics.GetHdc();
            bool captured;
            try { captured = PrintWindow(window, dc, 2); }
            finally { graphics.ReleaseHdc(dc); }
            if (!captured) return false;
            bitmap.Save(file, ImageFormat.Png);
            return true;
        }
    }
}
