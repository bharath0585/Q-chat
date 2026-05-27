import random
import numpy as np

class BBS84:
    """Simulation of Bennett-Brassard 1984 QKD protocol."""

    @staticmethod
    def generate_bits(n):
        """Generate random bits (0/1)."""
        return [random.randint(0, 1) for _ in range(n)]

    @staticmethod
    def generate_bases(n):
        """Generate random bases: 0 = rectilinear (+), 1 = diagonal (x)."""
        return [random.randint(0, 1) for _ in range(n)]

    @staticmethod
    def measure(bit, basis_alice, basis_bob):
        """Simulate measurement: if bases match, result = bit; else random."""
        if basis_alice == basis_bob:
            return bit
        else:
            return random.randint(0, 1)

    @staticmethod
    def sift(alice_bits, alice_bases, bob_bases, bob_results):
        """Keep bits where bases match."""
        sifted = []
        for i in range(len(alice_bits)):
            if alice_bases[i] == bob_bases[i]:
                sifted.append((alice_bits[i], bob_results[i]))
        return sifted   # list of tuples (alice_bit, bob_bit)

    @staticmethod
    def estimate_error(sifted, sample_size=20):
        """Compare a random sample to estimate QBER."""
        if len(sifted) < sample_size:
            sample_size = len(sifted)
        indices = random.sample(range(len(sifted)), sample_size)
        errors = 0
        for idx in indices:
            if sifted[idx][0] != sifted[idx][1]:
                errors += 1
        error_rate = errors / sample_size if sample_size > 0 else 0
        # Remove the sample bits from sifted (they are sacrificed)
        remaining = [sifted[i] for i in range(len(sifted)) if i not in indices]
        return error_rate, remaining

    @staticmethod
    def run_protocol(n=256, error_threshold=0.11):
        """Run full BBS84 simulation."""
        # Alice prepares
        alice_bits = BBS84.generate_bits(n)
        alice_bases = BBS84.generate_bases(n)

        # Bob chooses bases
        bob_bases = BBS84.generate_bases(n)

        # Bob measures
        bob_results = []
        for i in range(n):
            res = BBS84.measure(alice_bits[i], alice_bases[i], bob_bases[i])
            bob_results.append(res)

        # Sift
        sifted = BBS84.sift(alice_bits, alice_bases, bob_bases, bob_results)

        # Error estimation
        error_rate, final_sifted = BBS84.estimate_error(sifted)

        if error_rate > error_threshold:
            # Eavesdropping detected, abort
            return None, error_rate, True

        # Final key (from Alice's bits that survived)
        final_key_bits = [pair[0] for pair in final_sifted]
        # Convert bits to bytes (hex string)
        key_hex = ''.join(str(b) for b in final_key_bits)
        return key_hex, error_rate, False