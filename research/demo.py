#!/usr/bin/env python3
"""Deterministic synthetic demonstration, NOT scanner performance evidence."""
import argparse
import random
from pathlib import Path
import perc


def make_rows(prefix, n, seed):
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        label = rng.choice(['http', 'ssh', 'tls'])
        hint = label if rng.random() < .8 else rng.choice(['http','ssh','tls','unknown'])
        observation = label if rng.random() < .9 else 'unknown'
        rows.append(dict(unit_id=f'{prefix}-{i}', label=label, port_hint=hint, observed_protocol=observation))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', default='research-demo-output')
    args = parser.parse_args()
    out = Path(args.output_dir); out.mkdir(parents=True,exist_ok=True)
    train, val, test = [make_rows(p,n,s) for p,n,s in [('train',3000,1),('validation',3000,2),('test',3000,3)]]
    model=perc.train(train,threshold=.9)
    cert=perc.certify(model,val)
    results=perc.evaluate(model,cert,test)
    results['synthetic_only']=True
    results['warning']='Simulated labels and observations from a deliberately simplified generator. Not real Nmor measurements, security validation, or a journal result.'
    for name,data in [('training',train),('validation',val),('test',test),('model',model),('certificate',cert),('results',results)]:
        perc.write(data,out/f'{name}.json')
    perc.write(results,None)

if __name__=='__main__': main()
