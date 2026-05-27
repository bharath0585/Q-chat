import random
import numpy as np

class BBSY:
    """Simulation of Bennett-Brassard-Simmons-Yuen (BBSY) QKD protocol.
    
    The BBSY protocol leverages quantum mechanics principles — specifically
    superposition and photon polarization — to securely generate and share
    cryptographic keys between communicating parties. Any attempt to intercept
    or measure quantum bits (qubits) immediately alters their state, alerting
    users to potential eavesdropping.
    """

    @staticmethod
    def generate_bits(n):
        """Generate random bits (0/1) representing qubit states."""
        return [random.randint(0, 1) for _ in range(n)]

    @staticmethod
    def generate_bases(n):
        """Generate random bases: 0 = rectilinear (+), 1 = diagonal (x).
        Represents photon polarization measurement basis selection."""
        return [random.randint(0, 1) for _ in range(n)]

    @staticmethod
    def measure(bit, basis_alice, basis_bob):
        """Simulate quantum measurement: if bases match, result = bit; else random.
        This models the quantum mechanical property where measuring a photon
        in the wrong basis yields a random result."""
        if basis_alice == basis_bob:
            return bit
        else:
            return random.randint(0, 1)

    @staticmethod
    def sift(alice_bits, alice_bases, bob_bases, bob_results):
        """Keep bits where bases match (key sifting phase).
        After public comparison of basis choices, only bits measured
        with matching bases are retained for the final key."""
        sifted = []
        for i in range(len(alice_bits)):
            if alice_bases[i] == bob_bases[i]:
                sifted.append((alice_bits[i], bob_results[i]))
        return sifted   # list of tuples (alice_bit, bob_bit)

    @staticmethod
    def estimate_error(sifted, sample_size=20):
        """Compare a random sample to estimate Quantum Bit Error Rate (QBER).
        A high QBER indicates potential eavesdropping — a core security
        feature of the BBSY protocol."""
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
        """Run full BBSY QKD protocol simulation.
        
        Steps:
        1. Alice generates random qubits with random polarization bases
        2. Bob independently chooses measurement bases
        3. Bob measures each qubit (quantum channel)
        4. Alice and Bob compare bases over classical channel
        5. Matching-basis bits are sifted into the raw key
        6. A sample is sacrificed to estimate QBER
        7. If QBER > threshold, eavesdropping is detected → abort
        8. Otherwise, the remaining sifted bits form the shared secret key
        """
        # Alice prepares qubits with random polarization
        alice_bits = BBSY.generate_bits(n)
        alice_bases = BBSY.generate_bases(n)

        # Bob chooses measurement bases
        bob_bases = BBSY.generate_bases(n)

        # Bob measures (quantum channel transmission)
        bob_results = []
        for i in range(n):
            res = BBSY.measure(alice_bits[i], alice_bases[i], bob_bases[i])
            bob_results.append(res)

        # Sift — keep only matching-basis bits
        sifted = BBSY.sift(alice_bits, alice_bases, bob_bases, bob_results)

        # Error estimation (QBER check for eavesdropping detection)
        error_rate, final_sifted = BBSY.estimate_error(sifted)

        if error_rate > error_threshold:
            # Eavesdropping detected, abort protocol
            return None, error_rate, True

        # Final key (from Alice's bits that survived)
        final_key_bits = [pair[0] for pair in final_sifted]
        # Convert bits to hex string
        key_hex = ''.join(str(b) for b in final_key_bits)
        return key_hex, error_rate, False
