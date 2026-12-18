"""Small inert fixtures, not evidence of independent test accuracy."""
import unittest
from experiments.model_v3_independent_intake import screen,numerical_gate,wilson
class IntakeTests(unittest.TestCase):
    def test_screen(self):
        def row(text,label):return {"text":text,"label":label}
        rows=[row("review old notes today",0),row("Review old notes today",1),
              row("prepare lecture slides for class",0),row("prepare lecture slides for class",1),
              row("summarize the new assignment",0),row("summarize the new assignment",0),
              row("  ",0)]
        kept,excluded=screen(rows,["review old notes today"])
        self.assertEqual(len(kept),1)
        self.assertEqual(excluded["exact_prior_overlap"],2)
        self.assertEqual(excluded["conflicting_labels"],2)
        self.assertEqual(excluded["exact_duplicates"],1)
    def test_gate(self):
        b={"accuracy":.60,"precision":.60,"recall":.60,"f1":.60,"false_positive_rate":.3}
        c={"accuracy":.95,"precision":.95,"recall":.95,"f1":.95,"false_positive_rate":.1}
        self.assertTrue(numerical_gate(b,c)["numerical_gate_passed"])
        self.assertFalse(numerical_gate(b,{**c,"false_positive_rate":.4})["numerical_gate_passed"])
        self.assertFalse(numerical_gate(b,{**c,"precision":.70})["numerical_gate_passed"])
    def test_wilson(self):
        lo,hi=wilson(50,100)
        self.assertLess(lo,.5); self.assertGreater(hi,.5)
        self.assertIsNone(wilson(0,0))
if __name__=="__main__":unittest.main()
