import type { ReactNode } from 'react';

export function ScreenHead({
  kicker,
  title,
  intent,
  actions,
}: {
  kicker: string;
  title: string;
  intent: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="screen-head">
      <div>
        <div className="screen-kicker">
          <span aria-hidden="true">{kicker}</span>
        </div>
        <h1 className="screen-title">{title}</h1>
        <p className="screen-intent">{intent}</p>
      </div>
      {actions ? <div className="screen-actions">{actions}</div> : null}
    </div>
  );
}
