import math
import unittest
import perc


def row(uid, label='http', hint='http', observed='http'):
    return dict(unit_id=uid, label=label, port_hint=hint, observed_protocol=observed)


def dataset(prefix, n=100):
    return [row(f'{prefix}{i}', 'http', 'http', 'http') if i%2 else row(f'{prefix}{i}', 'ssh','ssh','ssh') for i in range(n)]


class TestPerc(unittest.TestCase):
    def setUp(self):
        self.model = perc.train(dataset('train'))

    def test_probabilities_normalized(self):
        result = perc.predict(self.model, row('query'))
        self.assertAlmostEqual(sum(result['scores'].values()), 1)
        self.assertEqual(result['decision'], 'report')
        self.assertEqual(result['label'], 'http')

    def test_unseen_feature_abstains(self):
        self.assertEqual(perc.predict(self.model, row('x',hint='other'))['decision'], 'abstain')

    def test_tie_abstains_even_at_low_threshold(self):
        m = perc.train([row('a'), row('b',label='ssh')], threshold=0.5)
        self.assertEqual(perc.predict(m,row('x'))['decision'],'abstain')

    def test_duplicate_unit_rejected(self):
        with self.assertRaises(ValueError): perc.train([row('x'), row('x',label='ssh')])

    def test_leakage_rejected(self):
        with self.assertRaises(ValueError): perc.certify(self.model, dataset('train'))

    def test_bound_math(self):
        c = perc.certify(self.model, dataset('val',1000), epsilon=.05)
        self.assertAlmostEqual(c['risk_upper_bound'], math.sqrt(math.log(20)/2000))
        self.assertTrue(c['certified'])
        self.assertFalse(perc.certify(self.model,dataset('small',10))['certified'])

    def test_zero_coverage_not_certified(self):
        c=perc.certify(self.model,[row('v',hint='other')])
        self.assertIsNone(c['risk_upper_bound']); self.assertFalse(c['certified'])

    def test_test_set_disjoint(self):
        c=perc.certify(self.model,dataset('val'))
        with self.assertRaises(ValueError): perc.evaluate(self.model,c,dataset('val'))
        self.assertEqual(perc.evaluate(self.model,c,dataset('test'))['metrics']['errors'],0)

    def test_model_hash_mismatch(self):
        c=perc.certify(self.model,dataset('val'))
        self.model['threshold']=0.95
        with self.assertRaises(ValueError): perc.evaluate(self.model,c,dataset('test'))

    def test_wrong_class_counted(self):
        m=perc.metrics(self.model,[row('test',label='other')])
        self.assertEqual(m['errors'],1)
        self.assertGreater(m['multiclass_brier_on_scored'],1)

    def test_offline_cve_candidate(self):
        item=dict(vendor='example',product='fixture',version='1.0',evidence='operator_verified_inventory',source='synthetic')
        catalog=[dict(vendor='example',product='fixture',version='1.0',cve='CVE-2099-9999',source='fictional test only')]
        result=perc.correlate([item],catalog)
        self.assertEqual(result['results'][0]['status'],'candidate_for_review')
        self.assertEqual(perc.correlate([dict(item,version='1.1')],catalog)['results'][0]['status'],'no_catalog_match')
        with self.assertRaises(ValueError): perc.correlate([dict(item,evidence='banner')],catalog)

    def test_scan_adapter(self):
        p=dict(port=80,state='open',service_identity=dict(port_hint='http',observed_protocol='http',evidence='protocol_observed'))
        scan=dict(schema_version='1.0',hosts=[dict(ip='127.0.0.1',ports=[p,dict(p,state='closed')])])
        out=perc.assess_scan(self.model,scan)
        self.assertEqual(len(out['results']),1)
        self.assertEqual(out['results'][0]['observation_sha256'],perc.digest(p))


if __name__=='__main__': unittest.main()
