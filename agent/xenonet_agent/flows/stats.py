"""Running statistics without storing every value.

A long flow can have hundreds of thousands of packets. Instead of keeping a
list of every packet length, we update mean and variance incrementally with
Welford's algorithm: constant memory, numerically stable.
"""
import math


class RunningStats:
    __slots__ = ("n", "total", "mean", "_m2", "min", "max")

    def __init__(self) -> None:
        self.n = 0
        self.total = 0.0
        self.mean = 0.0
        self._m2 = 0.0
        self.min = 0.0
        self.max = 0.0

    def add(self, x: float) -> None:
        self.n += 1
        self.total += x
        delta = x - self.mean
        self.mean += delta / self.n
        self._m2 += delta * (x - self.mean)
        if self.n == 1:
            self.min = self.max = x
        else:
            self.min = min(self.min, x)
            self.max = max(self.max, x)

    @property
    def std(self) -> float:
        """Sample standard deviation (n-1), 0 when fewer than 2 values."""
        return math.sqrt(self._m2 / (self.n - 1)) if self.n > 1 else 0.0
