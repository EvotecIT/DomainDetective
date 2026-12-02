using System;
using System.Collections.Generic;

namespace DomainDetective.IpIntelligence;

/// <summary>
/// Immutable address-range index: sorted parallel arrays searched with a binary search. IPv4 ranges take 12 bytes
/// and IPv6 ranges 36 bytes, plus 4 bytes each when ranges overlap. Identical values are stored once.
/// </summary>
/// <remarks>
/// Nested ranges resolve to the most specific one. Each range records its nearest enclosing range, so a lookup that
/// lands on a range ending before the address climbs to the range that still contains it.
/// </remarks>
internal sealed class IpRangeTable<T> where T : class {
    private readonly uint[] _v4Start;
    private readonly uint[] _v4End;
    private readonly int[] _v4Value;
    private readonly int[]? _v4Parent;
    private readonly ulong[] _v6StartHigh;
    private readonly ulong[] _v6StartLow;
    private readonly ulong[] _v6EndHigh;
    private readonly ulong[] _v6EndLow;
    private readonly int[] _v6Value;
    private readonly int[]? _v6Parent;
    private readonly T[] _values;

    internal IpRangeTable(uint[] v4Start, uint[] v4End, int[] v4Value, int[]? v4Parent,
        ulong[] v6StartHigh, ulong[] v6StartLow, ulong[] v6EndHigh, ulong[] v6EndLow, int[] v6Value, int[]? v6Parent, T[] values) {
        _v4Start = v4Start;
        _v4End = v4End;
        _v4Value = v4Value;
        _v4Parent = v4Parent;
        _v6StartHigh = v6StartHigh;
        _v6StartLow = v6StartLow;
        _v6EndHigh = v6EndHigh;
        _v6EndLow = v6EndLow;
        _v6Value = v6Value;
        _v6Parent = v6Parent;
        _values = values;
    }

    internal int Count => _v4Start.Length + _v6StartHigh.Length;

    internal int IPv4Count => _v4Start.Length;

    internal int IPv6Count => _v6StartHigh.Length;

    internal T? Find(IpNumber address, out IpNumber first, out IpNumber last) {
        first = last = default;
        if (!address.IsIPv6) {
            uint value = (uint)address.Low;
            int index = UpperBound(_v4Start, value) - 1;
            while (index >= 0 && _v4End[index] < value) {
                index = _v4Parent == null ? -1 : _v4Parent[index];
            }
            if (index < 0) {
                return null;
            }
            first = new IpNumber(0, _v4Start[index], false);
            last = new IpNumber(0, _v4End[index], false);
            return _values[_v4Value[index]];
        }

        int i = UpperBound(_v6StartHigh, _v6StartLow, address.High, address.Low) - 1;
        while (i >= 0 && Less(_v6EndHigh[i], _v6EndLow[i], address.High, address.Low)) {
            i = _v6Parent == null ? -1 : _v6Parent[i];
        }
        if (i < 0) {
            return null;
        }
        first = new IpNumber(_v6StartHigh[i], _v6StartLow[i], true);
        last = new IpNumber(_v6EndHigh[i], _v6EndLow[i], true);
        return _values[_v6Value[i]];
    }

    private static int UpperBound(uint[] starts, uint value) {
        int low = 0, high = starts.Length;
        while (low < high) {
            int mid = low + ((high - low) >> 1);
            if (starts[mid] <= value) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return low;
    }

    private static int UpperBound(ulong[] highs, ulong[] lows, ulong high, ulong low) {
        int lo = 0, hi = highs.Length;
        while (lo < hi) {
            int mid = lo + ((hi - lo) >> 1);
            if (!Less(high, low, highs[mid], lows[mid])) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    private static bool Less(ulong aHigh, ulong aLow, ulong bHigh, ulong bLow) => aHigh < bHigh || aHigh == bHigh && aLow < bLow;
}

/// <summary>Collects ranges, then sorts them and builds an <see cref="IpRangeTable{T}"/>.</summary>
internal sealed class IpRangeTableBuilder<T> where T : class {
    private readonly Dictionary<T, int> _valueIndex;
    private readonly List<T> _values = new();
    private readonly List<uint> _v4Start = new();
    private readonly List<uint> _v4End = new();
    private readonly List<int> _v4Value = new();
    private readonly List<ulong> _v6StartHigh = new();
    private readonly List<ulong> _v6StartLow = new();
    private readonly List<ulong> _v6EndHigh = new();
    private readonly List<ulong> _v6EndLow = new();
    private readonly List<int> _v6Value = new();

    internal IpRangeTableBuilder(IEqualityComparer<T>? comparer = null) {
        _valueIndex = new Dictionary<T, int>(comparer ?? EqualityComparer<T>.Default);
    }

    /// <summary>Adds a range. Ranges whose ends are reversed or mix address families are ignored.</summary>
    internal bool Add(IpNumber first, IpNumber last, T value) {
        if (first.IsIPv6 != last.IsIPv6 || first.CompareTo(last) > 0) {
            return false;
        }
        if (!_valueIndex.TryGetValue(value, out int index)) {
            index = _values.Count;
            _values.Add(value);
            _valueIndex[value] = index;
        }
        if (!first.IsIPv6) {
            _v4Start.Add((uint)first.Low);
            _v4End.Add((uint)last.Low);
            _v4Value.Add(index);
        } else {
            _v6StartHigh.Add(first.High);
            _v6StartLow.Add(first.Low);
            _v6EndHigh.Add(last.High);
            _v6EndLow.Add(last.Low);
            _v6Value.Add(index);
        }
        return true;
    }

    internal IpRangeTable<T> Build() {
        BuildV4(out uint[] v4Start, out uint[] v4End, out int[] v4Value, out int[]? v4Parent);
        BuildV6(out ulong[] sh, out ulong[] sl, out ulong[] eh, out ulong[] el, out int[] v6Value, out int[]? v6Parent);
        return new IpRangeTable<T>(v4Start, v4End, v4Value, v4Parent, sh, sl, eh, el, v6Value, v6Parent, _values.ToArray());
    }

    private void BuildV4(out uint[] start, out uint[] end, out int[] value, out int[]? parent) {
        int count = _v4Start.Count;
        int[] order = Order(count, (a, b) => {
            int c = _v4Start[a].CompareTo(_v4Start[b]);
            return c != 0 ? c : _v4End[b].CompareTo(_v4End[a]);
        }, i => i == 0 || _v4Start[i - 1] < _v4Start[i] || _v4Start[i - 1] == _v4Start[i] && _v4End[i - 1] >= _v4End[i]);

        var s = new List<uint>(count);
        var e = new List<uint>(count);
        var v = new List<int>(count);
        bool overlaps = false;
        foreach (int i in order) {
            int n = s.Count;
            if (n > 0 && _v4Start[i] <= e[n - 1]) {
                overlaps = true;
            }
            // Adjacent ranges with the same value become one while the table has no overlaps.
            if (!overlaps && n > 0 && v[n - 1] == _v4Value[i] && e[n - 1] != uint.MaxValue && e[n - 1] + 1 == _v4Start[i]) {
                e[n - 1] = _v4End[i];
                continue;
            }
            s.Add(_v4Start[i]);
            e.Add(_v4End[i]);
            v.Add(_v4Value[i]);
        }
        uint[] starts = s.ToArray(), ends = e.ToArray();
        start = starts;
        end = ends;
        value = v.ToArray();
        parent = overlaps ? Parents(starts.Length, (a, b) => ends[a] >= starts[b]) : null;
    }

    private void BuildV6(out ulong[] startHigh, out ulong[] startLow, out ulong[] endHigh, out ulong[] endLow, out int[] value, out int[]? parent) {
        int count = _v6StartHigh.Count;
        int[] order = Order(count, (a, b) => {
            int c = Compare(_v6StartHigh[a], _v6StartLow[a], _v6StartHigh[b], _v6StartLow[b]);
            return c != 0 ? c : Compare(_v6EndHigh[b], _v6EndLow[b], _v6EndHigh[a], _v6EndLow[a]);
        }, i => {
            if (i == 0) {
                return true;
            }
            int c = Compare(_v6StartHigh[i - 1], _v6StartLow[i - 1], _v6StartHigh[i], _v6StartLow[i]);
            return c < 0 || c == 0 && Compare(_v6EndHigh[i - 1], _v6EndLow[i - 1], _v6EndHigh[i], _v6EndLow[i]) >= 0;
        });

        var sh = new List<ulong>(count);
        var sl = new List<ulong>(count);
        var eh = new List<ulong>(count);
        var el = new List<ulong>(count);
        var v = new List<int>(count);
        bool overlaps = false;
        foreach (int i in order) {
            int n = sh.Count;
            if (n > 0 && Compare(_v6StartHigh[i], _v6StartLow[i], eh[n - 1], el[n - 1]) <= 0) {
                overlaps = true;
            }
            if (!overlaps && n > 0 && v[n - 1] == _v6Value[i] && IsNext(eh[n - 1], el[n - 1], _v6StartHigh[i], _v6StartLow[i])) {
                eh[n - 1] = _v6EndHigh[i];
                el[n - 1] = _v6EndLow[i];
                continue;
            }
            sh.Add(_v6StartHigh[i]);
            sl.Add(_v6StartLow[i]);
            eh.Add(_v6EndHigh[i]);
            el.Add(_v6EndLow[i]);
            v.Add(_v6Value[i]);
        }
        startHigh = sh.ToArray();
        startLow = sl.ToArray();
        endHigh = eh.ToArray();
        endLow = el.ToArray();
        value = v.ToArray();
        ulong[] h = startHigh, l = startLow, xh = endHigh, xl = endLow;
        parent = overlaps ? Parents(h.Length, (a, b) => Compare(xh[a], xl[a], h[b], l[b]) >= 0) : null;
    }

    /// <summary>Indices in sorted order; skips the sort when the input is already ordered, as published datasets are.</summary>
    private static int[] Order(int count, Comparison<int> compare, Func<int, bool> inOrderWithPrevious) {
        var order = new int[count];
        bool sorted = true;
        for (int i = 0; i < count; i++) {
            order[i] = i;
            if (sorted && !inOrderWithPrevious(i)) {
                sorted = false;
            }
        }
        if (!sorted) {
            Array.Sort(order, compare);
        }
        return order;
    }

    /// <summary>
    /// For ranges sorted by start, the nearest earlier range that is still open at each start (its enclosing range).
    /// </summary>
    private static int[] Parents(int count, Func<int, int, bool> endsAtOrAfterStartOf) {
        var parent = new int[count];
        var open = new Stack<int>();
        for (int i = 0; i < count; i++) {
            while (open.Count > 0 && !endsAtOrAfterStartOf(open.Peek(), i)) {
                open.Pop();
            }
            parent[i] = open.Count > 0 ? open.Peek() : -1;
            open.Push(i);
        }
        return parent;
    }

    private static int Compare(ulong aHigh, ulong aLow, ulong bHigh, ulong bLow) {
        int c = aHigh.CompareTo(bHigh);
        return c != 0 ? c : aLow.CompareTo(bLow);
    }

    private static bool IsNext(ulong endHigh, ulong endLow, ulong startHigh, ulong startLow) {
        if (endLow == ulong.MaxValue) {
            return endHigh != ulong.MaxValue && startHigh == endHigh + 1 && startLow == 0;
        }
        return startHigh == endHigh && startLow == endLow + 1;
    }
}
