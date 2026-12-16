/*
 * From Uiverse.io by satyamchaudharydev - https://uiverse.io/satyamchaudharydev/ugly-bulldog-75
 * MIT License, Copyright (c) satyamchaudharydev (satyam)
 */
import React from 'react';
import './WaveLoader.css';

export default function WaveLoader({ size = 'sm', label = '' }) {
  return (
    <span className={`ram-wave-wrap ram-wave-${size}`} role="status" aria-live="polite">
      <span className="ram-wave-loader" aria-hidden="true">
        <span />
        <span />
        <span />
        <span />
        <span />
      </span>
      {label && <span className="ram-wave-label">{label}</span>}
    </span>
  );
}
