import unittest
from .coordinate import Gates, coordinate
from .scheduler import Receipt
from .test_scheduler import plan


class FakeAdapter:
    def __init__(self):
        self.now = 0
        self.work = {}
        self.launched = []
        self.stopped = []
    def launch(self, phase):
        self.work[phase.operation] = self.now
        self.launched.append(phase.operation)
    def finished(self):
        ready = [op for op, at in self.work.items() if self.now >= at+5000]
        return [Receipt(op, (at:=self.work.pop(op)), at+5000, True, True) for op in ready]
    def stop(self, operation):
        self.stopped.append(operation)
        self.work.pop(operation)
        return True
    def pause(self):
        self.now += 1000


class Coordination(unittest.TestCase):
    def run_fake(self, adapter, gates):
        return coordinate(plan(), adapter, gates=gates, clock_ms=lambda:adapter.now,
                          pause=adapter.pause, checkpoint=lambda *_:None)
    def test_unauthorized_does_not_touch_adapter(self):
        a=FakeAdapter()
        with self.assertRaises(PermissionError):
            self.run_fake(a,Gates(True,True,True,True,True,False))
        self.assertEqual(a.launched,[])
    def test_six_bounded_operations(self):
        a=FakeAdapter()
        result=self.run_fake(a,Gates(True,True,True,True,True,True))
        self.assertEqual(len(a.launched),6)
        self.assertEqual(result['observed_first_phase_concurrency_ms'],1000)
        self.assertEqual(a.stopped,[])
    def test_late_worker_cannot_enable_phase_two(self):
        class Late(FakeAdapter):
            def finished(self):
                return []
        a=Late()
        result=self.run_fake(a,Gates(True,True,True,True,True,True))
        self.assertEqual(len(a.launched),3)
        self.assertEqual(len(a.stopped),3)
        self.assertEqual(result['states']['a2-2'],'predecessor-unverified')
