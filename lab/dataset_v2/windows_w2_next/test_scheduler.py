import unittest
from .scheduler import Window, Receipt, Scheduler

def plan():
    specs=(('a1',0,8000,73000,81000),('a2',2000,10000,130000,138000),('b1',4000,12000,192000,200000))
    return [Window(f'{i}-{j}',i,j,a,b) for i,s,e,t,f in specs for j,a,b in ((1,s,e),(2,t,f))]

class SchedulerTests(unittest.TestCase):
    def test_concurrency_and_interrupted_predecessor(self):
        s=Scheduler(plan())
        for t,op in ((0,'a1-1'),(2000,'a2-1'),(4000,'b1-1')):
            self.assertEqual([w.operation for w in s.advance(t)[0]],[op])
        for op,a,b in [('a1-1',3,7000),('a2-1',2004,8000),('b1-1',4006,10000)]:
            s.finish(Receipt(op,a,b,True,False))
        self.assertEqual(s.summary()['observed_first_phase_concurrency_ms'],2994)
        self.assertEqual(s.advance(73000)[0][0].operation,'a1-2')
        s.finish(Receipt('a1-2',73005,74900,True,False))
        self.assertEqual(s.summary()['states']['a1-2'],'invalid-receipt')

    def test_stop_is_explicit_and_stale_receipt_is_rejected(self):
        s=Scheduler(plan())
        s.advance(0)
        starts, stops=s.advance(8000)
        self.assertEqual(stops,['a1-1'])
        with self.assertRaises(ValueError):
            s.finish(Receipt('a1-1',1,7999,True,True))
        with self.assertRaises(ValueError):
            s.advance(7999)
        s.advance(73000)
        self.assertEqual(s.summary()['states']['a1-2'],'predecessor-unverified')

    def test_no_catchup(self):
        s=Scheduler(plan())
        starts,stops=s.advance(200000)
        self.assertEqual((starts,stops),([],[]))
        self.assertEqual(set(s.summary()['states'].values()),{'missed'})

if __name__=='__main__':
    unittest.main()
