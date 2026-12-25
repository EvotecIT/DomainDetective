namespace DomainDetective;

public partial class SpfAnalysis {
    // Receivers stop at ten lookups. Counting further tells how far a policy is over the limit, but its owner decides how
    // many includes there are, so every walk through a policy ends here.
    private const int MaxCountedLookups = 100;
    private const int MaxPolicyDepth = 20;

    /// <summary>The lookups that one walk through a policy may still follow.</summary>
    private sealed class LookupBudget {
        private int _left = MaxCountedLookups;
        private bool _reported;

        /// <summary>Whether the walk left out part of the policy.</summary>
        internal bool Exhausted { get; private set; }

        /// <summary>Takes one lookup made at the given include depth.</summary>
        internal bool TryTake(int depth = 0) {
            if (Exhausted || _left == 0 || depth >= MaxPolicyDepth) {
                Exhausted = true;
                return false;
            }
            _left--;
            return true;
        }

        /// <summary>True once, so that a policy with thousands of terms left out gives one message.</summary>
        internal bool ShouldReport() => Exhausted && !_reported && (_reported = true);
    }
}
