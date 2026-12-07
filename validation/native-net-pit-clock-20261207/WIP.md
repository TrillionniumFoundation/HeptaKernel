# Unqualified PIT0/network clock checkpoint

This checkpoint preserves the new native HIA clock/multiplexer and its explicit
coarse lower-bound contract before compilation or device execution. No timer,
retransmission, elapsed-time accuracy or successful IRQ execution is credited.
The original e1000 function bodies are retained; the preceding TCP6/INTx
qualification remains separate and unchanged.
