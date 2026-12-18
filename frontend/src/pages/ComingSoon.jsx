// Honest placeholder for modules that are not built yet. It states which
// milestone delivers the page instead of showing fake data.
import { useLocation } from 'react-router-dom';
import { findNavItem } from '../navigation.js';
import { PageHeader } from '../components/ui/Card.jsx';
import { EmptyState } from '../components/ui/Feedback.jsx';
import { Badge } from '../components/ui/Badge.jsx';

export default function ComingSoon() {
  const item = findNavItem(useLocation().pathname);
  if (!item) return null;
  return (
    <>
      <PageHeader title={item.label} actions={<Badge color="yellow">Milestone {item.milestone}</Badge>} />
      <EmptyState icon={item.icon} title="Not built yet">
        <p>{item.summary}</p>
        <p className="mt-2">This page is implemented in Milestone {item.milestone} and will show live data from the backend.</p>
      </EmptyState>
    </>
  );
}
