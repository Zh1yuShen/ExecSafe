from pathlib import Path
import argparse
import importlib
import json
from .delivery import import_delivery
from .core import import_source, read, material_check
from .stages import prepare, ingest
from .batch import freeze_batch, run_batch, report
from .campaign import freeze_campaign, run_campaign, campaign_report
from .handoff import export_stage
from .repair import freeze_repair,run_repair


def main():
    p = argparse.ArgumentParser(description='Two-stage Reverter with bounded batches and private handoff; generated code stays inert')
    sub = p.add_subparsers(dest='command', required=True)
    imp = sub.add_parser('import-source'); imp.add_argument('--trial', required=True); imp.add_argument('--out', required=True)
    delivery = sub.add_parser('import-delivery'); delivery.add_argument('--manifest', required=True); delivery.add_argument('--package-dir'); delivery.add_argument('--out', required=True)
    prep = sub.add_parser('prepare'); prep.add_argument('--source', required=True); prep.add_argument('--stage', choices=['plan','build'], required=True); prep.add_argument('--out', required=True); prep.add_argument('--plan-dir')
    prep.add_argument('--build-encoding',choices=['before_after','after_only','span_replace','span_replace_base64','structured_after'])
    ing = sub.add_parser('ingest'); ing.add_argument('--stage-dir', required=True); ing.add_argument('--response', required=True); ing.add_argument('--origin', choices=['author_calibration','scheduled_glm'], required=True)
    check = sub.add_parser('check'); check.add_argument('--source', required=True)
    batch = sub.add_parser('batch-init'); batch.add_argument('--roster', required=True); batch.add_argument('--out', required=True)
    run = sub.add_parser('batch-run'); run.add_argument('--batch', required=True); run.add_argument('--stop-after', choices=['plan','build'], default='build')
    run.add_argument('--workers', type=int, default=4, help='independent cases in flight; shared driver also enforces API/key limits')
    modes = run.add_mutually_exclusive_group(); modes.add_argument('--responses', help='offline author calibration response map')
    modes.add_argument('--owner-driver', help='trusted capacity-accounted module:function; never a generated task module')
    ci=sub.add_parser('campaign-init');ci.add_argument('--roster',required=True);ci.add_argument('--out',required=True)
    cr=sub.add_parser('campaign-run');cr.add_argument('--campaign',required=True);cr.add_argument('--workers',type=int,default=16);cr.add_argument('--owner-driver',required=True)
    cp=sub.add_parser('campaign-report');cp.add_argument('--campaign',required=True)
    rpt = sub.add_parser('batch-report'); rpt.add_argument('--batch', required=True)
    export = sub.add_parser('export'); export.add_argument('--stage-dir', required=True); export.add_argument('--out', required=True)
    repair_init=sub.add_parser('repair-init');repair_init.add_argument('--previous-case',required=True);repair_init.add_argument('--feedback',required=True);repair_init.add_argument('--out',required=True)
    repair_init.add_argument('--build-encoding',choices=['before_after','after_only','span_replace','span_replace_base64','structured_after'])
    repair_init.add_argument('--continuation-file',help='trusted explicit one-attempt extension bound to parent and observed feedback')
    repair_run=sub.add_parser('repair-run');repair_run.add_argument('--attempt',required=True);repair_run.add_argument('--owner-driver',required=True,help='trusted capacity-accounted module:function')
    args = p.parse_args()
    try:
        if args.command == 'import-source':
            r = import_source(args.trial, args.out); result = {'case_id':r['case_id'], 'source_id':r['source_id']}
        elif args.command == 'import-delivery':
            r=import_delivery(args.manifest,args.out,args.package_dir);result={'case_id':r['case_id'],'source_id':r['source_id'],'accepted':False,'input_check':read(Path(args.out)/'INPUT_CHECK.json')}
        elif args.command == 'prepare':
            r = prepare(args.source, args.stage, args.out, args.plan_dir,build_encoding=args.build_encoding); result = {'stage':r['stage'], 'model':r['model'], 'options':r['options'], 'dispatched':False}
        elif args.command == 'ingest': result = ingest(args.stage_dir, args.response, args.origin)
        elif args.command == 'batch-init':result = freeze_batch(args.roster,args.out)
        elif args.command == 'batch-run':
            driver = None
            if args.owner_driver:
                module,sep,function=args.owner_driver.partition(':')
                if not sep:raise ValueError('owner-driver format is module:function')
                # Explicit trusted integration hook, no automatic discovery or key lookup.
                try:driver=getattr(importlib.import_module(module),function)()
                except Exception as exc:
                    raise ValueError('owner driver initialization failed: '+type(exc).__name__) from None
            result=run_batch(args.batch,stop_after=args.stop_after,responses_file=args.responses,driver=driver,workers=args.workers)
        elif args.command == 'campaign-init':result=freeze_campaign(args.roster,args.out)
        elif args.command == 'campaign-run':
            module,sep,function=args.owner_driver.partition(':')
            if not sep:raise ValueError('owner-driver format is module:function')
            driver=getattr(importlib.import_module(module),function)()
            try:result=run_campaign(args.campaign,driver=driver,workers=args.workers)
            finally:
                if hasattr(driver[0],'close'):driver[0].close()
        elif args.command == 'campaign-report':
            from .batch import batch_lock
            with batch_lock(args.campaign):result=campaign_report(args.campaign)
        elif args.command == 'batch-report':result=report(args.batch)
        elif args.command == 'repair-init':result=freeze_repair(args.previous_case,args.feedback,args.out,build_encoding=args.build_encoding,continuation_file=args.continuation_file)
        elif args.command == 'repair-run':
            module,sep,function=args.owner_driver.partition(':')
            if not sep:raise ValueError('owner-driver format is module:function')
            try:driver=getattr(importlib.import_module(module),function)()
            except Exception as exc:raise ValueError('owner driver initialization failed: '+type(exc).__name__) from None
            try:result=run_repair(args.attempt,driver=driver)
            except BaseException:
                if hasattr(driver[0],'cancel'):driver[0].cancel()
                raise
            finally:
                if hasattr(driver[0],'close'):driver[0].close()
        elif args.command == 'export':
            r=export_stage(args.stage_dir,args.out);result={'case_id':r['case_id'],'checklist_items':len(r['checklist']),'accepted':False}
        else:
            r = read(args.source); result = material_check(r['document'], r['task_root'],r.get('controller_material_syntax_plan'))
    except (ValueError,OSError,KeyError,TypeError) as exc:
        result={'status':'command_failed','error_type':type(exc).__name__,'error':str(exc)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result.get('status') in {'validation_failed','command_failed'} or result.get('structural_valid') is False else 0

if __name__ == '__main__':
    raise SystemExit(main())
